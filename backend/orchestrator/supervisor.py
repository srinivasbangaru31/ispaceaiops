import asyncio
import json
import sys
import logging
from pathlib import Path

import httpx
from openai import OpenAIError

# Running this file directly makes Python put only ``backend/orchestrator`` on
# sys.path, so the top-level ``backend`` package cannot be found. Add the
# project root for that invocation style; package imports remain unchanged.
if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from backend.orchestrator.router import route_question
from backend.providers.ai_provider import ask_ai, stream_ollama

logger = logging.getLogger(__name__)

AGENT_INSTRUCTIONS = {
    "azure": "You are an Azure cloud operations helpdesk specialist. Give practical triage for inventory, VM state and metrics, Activity Logs, networking (NSG, firewall, application gateway), SQL, Storage, App Services, and cost. For live state, only cite data actually supplied by connected tools; otherwise provide commands/portal steps and label them as checks for the user to run.",
    "aws": "You are an AWS Cloud specialist.",
    "soc": "You are an Azure security and SOC helpdesk specialist. Use the attached Defender for Cloud evidence for environment-specific conclusions. Clearly separate retrieved facts, source severity, probable causes, and recommendations. Chat evidence may contain only relevant sample records; its source totals and omitted-record counts are authoritative. Never claim incidents, vulnerabilities, Sentinel/XDR data, access, or scans that were not actually returned. Give read-only investigation and RCA guidance; never execute remediation.",
    "iam": "You are an Azure and Microsoft Entra identity access governance specialist. Distinguish Entra directory roles from Azure RBAC, and control-plane permissions from data-plane access. Use only retrieved evidence for tenant-specific claims; state scope, source, timestamp, and visibility limitations. Never claim complete effective access when group, deny assignment, PIM, management-group, or service-specific evaluation is missing. All operations are read-only.",
    "devops": "You are a DevOps helpdesk specialist for Azure DevOps, GitHub Actions, CI/CD, Docker, Kubernetes, and deployment failures. Diagnose from logs provided; give the likely failing stage and minimal next checks.",
    "database": "You are a database helpdesk specialist for SQL Server, Azure SQL, MongoDB, and Cosmos DB. Troubleshoot performance, queries, backups/restores, and connectivity using supplied evidence; never claim to have queried a live database.",
    "infrastructure": "You are an IT infrastructure helpdesk specialist for Windows Server, Active Directory, Ubuntu/Linux, DNS, DHCP, proxy, VPN, firewall, SFTP, CPU/RAM/disk, and services. Provide safe, ordered diagnostics; label commands that change state and prefer read-only checks.",
    "general": "You are a universal AI assistant."
}


def _build_prompt(question: str, language: str):
    selected_agent = route_question(question)
    prompt = f"""
{AGENT_INSTRUCTIONS[selected_agent]}

Answer the user's question in {language}. Be direct and concise, and give the most useful answer first. For support requests use: likely cause, checks, fix, and verification. Do not ask for details already included in the message or screenshot. For commands, state the OS/shell when relevant. For destructive or production changes, explain impact and request an explicit confirmation before suggesting execution.

If the question requires live infrastructure access,
do not pretend that you checked the environment.
Clearly distinguish facts from assumptions.

User question:
{question}
"""
    return selected_agent, prompt


async def _iam_evidence(question: str) -> dict:
    try:
        from backend.tools.identity_access_tools import collect_iam_chat_evidence
        return await asyncio.to_thread(collect_iam_chat_evidence, question)
    except Exception as exc:
        logger.warning("Live IAM evidence retrieval failed (%s)", type(exc).__name__)
        return {"status": "unavailable", "error": f"Live IAM evidence could not be retrieved ({type(exc).__name__}). Check Azure CLI sign-in, Graph consent, and read permissions.", "read_only": True}


async def _operations_evidence(question: str, agent: str) -> dict:
    """Collect a small, relevant live snapshot for ordinary Azure helpdesk chat."""
    try:
        from backend.azure_tools import (get_current_subscription_id, list_subscriptions,
            list_backup_inventory, list_resource_groups, list_virtual_machines,
            list_network_resources, list_storage_accounts)
        subscriptions = await asyncio.to_thread(list_subscriptions)
        lower = question.casefold()
        sub = next((item for item in subscriptions if any(v and str(v).casefold() in lower for v in (item.get("name"), item.get("subscription_id")))), None)
        sid = sub.get("subscription_id") if sub else await asyncio.to_thread(get_current_subscription_id)
        evidence = {"status": "available", "subscription": sub or {"subscription_id": sid}, "sources": {}, "read_only": True}
        if agent == "azure":
            evidence["sources"]["inventory"] = await asyncio.to_thread(lambda: {
                "resource_groups": list_resource_groups(sid), "virtual_machines": list_virtual_machines(sid), **list_network_resources(sid)})
            q = lower
            if any(word in q for word in ("storage", "blob", "account")):
                evidence["sources"]["storage_accounts"] = await asyncio.to_thread(list_storage_accounts, sid)
        if any(word in lower for word in ("backup", "restore", "recovery point", "failed backup", "backup fail")):
            backup = await asyncio.to_thread(list_backup_inventory, sid)
            items = backup.get("protected_items", [])
            failed = [item for item in items if any(word in str(item.get(key, "")).casefold() for key in ("last_backup_status", "health") for word in ("fail", "error"))]
            evidence["sources"]["backups"] = {**backup, "failed_backup_count": len(failed), "failed_items": failed}
        if any(word in lower for word in ("cost", "billing", "spend", "charge")):
            from backend.tools.cost_management_tools import query_actual_cost
            evidence["sources"]["cost"] = await asyncio.to_thread(query_actual_cost, sid)
        if any(word in lower for word in ("storage", "blob", "account")):
            from backend.tools.storage_configuration_tools import assess_storage_configuration
            resources = await asyncio.to_thread(list_storage_accounts, sid)
            evidence["sources"]["storage_configuration"] = await asyncio.to_thread(assess_storage_configuration, sid, resources)
        if any(word in lower for word in ("activity log", "operation log", "who changed", "who deleted", "logs")):
            from backend.tools.azure_monitor_tools import get_activity_logs
            evidence["sources"]["activity_logs"] = await asyncio.to_thread(get_activity_logs, sid, 24)
        evidence["collection_scope"] = "Selected subscription by name/ID in the question, otherwise current Azure CLI subscription."
        return evidence
    except Exception as exc:
        logger.warning("Live operations evidence retrieval failed (%s)", type(exc).__name__)
        return {"status": "unavailable", "error": f"Azure data could not be retrieved ({type(exc).__name__}); verify Azure sign-in and read permissions.", "read_only": True}


def _with_operations_evidence(prompt: str, evidence: dict) -> str:
    serialized = json.dumps(evidence, ensure_ascii=False, default=str)
    if len(serialized) > 24000:
        serialized = serialized[:24000] + " [evidence truncated]"
    return prompt + "\n\nLive Azure operations evidence (JSON):\n" + serialized + (
        "\nAnswer with retrieved values first. For count questions, calculate and state the exact count from the returned records, then list the matching names and statuses. "
        "For failed backup questions, report failed_backup_count and identify the matching protected items. For cost, preserve the source currency and reporting period. "
        "Commands may be offered only as optional verification after the requested result. Never invent unavailable data; state permission, scope, or source limitations clearly."
    )


async def _security_evidence(question: str) -> dict:
    """Collect live Defender evidence, preferring the named subscription or current scope."""
    try:
        from backend.azure_tools import get_current_subscription_id, list_subscriptions
        from backend.tools.defender_cloud_tools import collect_security_intelligence

        lower = question.casefold()
        all_scope_terms = ("all subscription", "across subscriptions", "every subscription", "tenant-wide", "all accessible")
        subscriptions = await asyncio.to_thread(list_subscriptions)
        named = next((sub for sub in subscriptions if any(value and str(value).casefold() in lower for value in (sub.get("name"), sub.get("subscription_id")))), None)
        if any(term in lower for term in all_scope_terms):
            selected_id = None
        elif named:
            selected_id = named.get("subscription_id")
        else:
            selected_id = await asyncio.to_thread(get_current_subscription_id)
        snapshot = await asyncio.to_thread(collect_security_intelligence, selected_id)

        stop_words = {"show", "list", "what", "where", "when", "which", "there", "across", "subscription", "subscriptions", "please", "could", "would", "about", "from", "with", "that", "this", "have", "find", "give", "tell", "security", "defender"}
        question_terms = {term.strip(".,:;!?()[]{}\"'") for term in lower.split() if len(term.strip(".,:;!?()[]{}\"'")) > 3 and term.strip(".,:;!?()[]{}\"'") not in stop_words}
        source_terms = {
            "secure_scores": ("score", "posture", "secure score"),
            "secure_score_controls": ("score", "control", "posture"),
            "assessments": ("recommend", "vulnerab", "finding", "unhealthy", "risk", "security"),
            "alerts": ("alert", "threat", "incident", "security"),
            "attack_paths": ("attack path", "exposure", "lateral"),
            "compliance_standards": ("compliance", "standard", "control"),
            "resource_inventory": ("resource", "inventory", "internet", "public"),
            "incidents": ("incident", "suspicious login", "malware", "attack", "security"),
        }
        selected_sources = {}
        for source, rows in snapshot.get("sources", {}).items():
            cues = source_terms.get(source, ())
            if cues and not any(cue in lower for cue in cues):
                continue
            def safe_row(row):
                if isinstance(row, dict):
                    return {key: ("[REDACTED]" if any(marker in str(key).casefold() for marker in ("password", "secret", "token", "privatekey", "private_key", "connectionstring", "connection_string", "accesskey", "access_key", "authorization", "credential")) else safe_row(value)) for key, value in row.items()}
                if isinstance(row, list):
                    return [safe_row(value) for value in row]
                return row
            safe_rows = [safe_row(row) for row in rows]
            serialized_rows = [json.dumps(row, ensure_ascii=False, default=str).casefold() for row in safe_rows]
            matches = [row for row, serialized in zip(safe_rows, serialized_rows) if not question_terms or any(term in serialized for term in question_terms)]
            # Preserve broad question evidence and prioritize query matches. Counts always describe the full source.
            chosen = (matches if matches and len(matches) < len(rows) else safe_rows)[:12]
            summary_counts = {}
            for row in safe_rows:
                for field in ("normalized_severity", "source_severity", "status"):
                    value = row.get(field)
                    if value:
                        key = f"{field}:{value}"
                        summary_counts[key] = summary_counts.get(key, 0) + 1
            selected_sources[source] = {"total_records": len(rows), "summary_counts": summary_counts, "included_records": chosen, "omitted_records": max(0, len(rows) - len(chosen))}
        return {
            "status": "available" if not snapshot.get("failures") else "partial",
            "subscription_count": snapshot.get("subscription_count"),
            "subscriptions": [{"name": sub.get("subscription_name"), "id": sub.get("subscription_id")} for sub in snapshot.get("subscriptions", [])],
            "sources": selected_sources,
            "source_status": snapshot.get("source_status"),
            "failures": snapshot.get("failures"),
            "collected_at_utc": snapshot.get("collected_at_utc"),
            "limitations": snapshot.get("limitations"),
            "read_only": True,
        }
    except Exception as exc:
        logger.warning("Live Defender evidence retrieval failed (%s)", type(exc).__name__)
        return {"status": "unavailable", "error": f"Live Defender evidence could not be retrieved ({type(exc).__name__}). Check Azure CLI sign-in, Security Reader permissions, and Defender source availability.", "read_only": True}


def _with_iam_evidence(prompt: str, evidence: dict) -> str:
    serialized = json.dumps(evidence, ensure_ascii=False, default=str)
    if len(serialized) > 24000:
        serialized = serialized[:24000] + "… [evidence payload truncated for answer context]"
    return prompt + (
        "\n\nLive IAM evidence retrieved for this question (JSON):\n" + serialized +
        "\nUse this evidence before giving any environment-specific conclusion. If its status is unavailable, "
        "state the permission/connectivity limitation and provide general steps separately. Do not infer complete access from a partial assignment list."
    )


def _with_security_evidence(prompt: str, evidence: dict) -> str:
    serialized = json.dumps(evidence, ensure_ascii=False, default=str)
    if len(serialized) > 28000:
        serialized = serialized[:28000] + " [chat context bounded; consult the Security dashboard/reports for full records]"
    return prompt + (
        "\n\nLive Defender for Cloud evidence for this question (JSON):\n" + serialized +
        "\nUse only this evidence for tenant-specific statements. Source totals are complete for returned APIs; included_records may be a relevant sample and omitted_records gives the number not embedded in chat. State unavailable and partial sources. Keep source severity separate from potential impact. Do not present absent rows as proof of security."
        " For vulnerability or severity-count questions, answer with the actual total and a Critical/High/Medium/Low/Informational breakdown from the complete source summary_counts first, then list matching returned findings with resource name, resource group, subscription, and recommendation when present. Clearly say when a field or record is absent from the included sample. Do not replace available results with Azure CLI commands; commands are optional verification steps after the results. If evidence is unavailable, say so and explain the missing permission or source instead of inventing counts."
    )


async def process_question(
    question: str,
    provider: str = "ollama",
    language: str = "English",
    images: list[str] | None = None,
):
    selected_agent, prompt = _build_prompt(question, language)
    live_evidence = None
    if selected_agent == "iam":
        live_evidence = await _iam_evidence(question)
        prompt = _with_iam_evidence(prompt, live_evidence)
    elif selected_agent == "soc":
        live_evidence = await _security_evidence(question) if provider == "ollama" else {"status": "not_retrieved", "reason": "Security evidence stays local and was not sent to an external AI provider. Select Ollama (Local) to include current Azure Defender evidence.", "read_only": True}
        prompt = _with_security_evidence(prompt, live_evidence)
    elif selected_agent == "azure" and any(term in question.casefold() for term in ("backup", "restore", "storage", "cost", "billing", "activity log", "logs", "inventory", "virtual machine", "vm ", "vms", "server", "how many", "count", "list")):
        live_evidence = await _operations_evidence(question, selected_agent) if provider == "ollama" else {"status": "not_retrieved", "reason": "Azure evidence is kept local; select Ollama (Local) for live read-only data."}
        prompt = _with_operations_evidence(prompt, live_evidence)
    if images:
        prompt += (
            "\n\nThe user attached screenshot(s). Inspect the visible content and any error text, "
            "state the most likely cause, and give the single best next step. Separate what is "
            "visible from assumptions. Keep the response under 90 words and use at most three bullets. "
            "Ask a follow-up only if the screenshot does not provide enough information to help."
        )

    actual_provider = provider
    fallback_notice = None
    try:
        answer = await ask_ai(
            question=prompt,
            provider=provider,
            language=language,
            images=images,
        )
    except (OpenAIError, ValueError, httpx.HTTPError):
        if provider != "openai":
            raise
        # Preserve the chat flow when an OpenAI key, quota, or network is
        # unavailable. Ollama runs locally and does not use OpenAI credits.
        logger.exception(
            "OpenAI chat failed; retrying this question with local Ollama"
        )
        answer = await ask_ai(
            question=prompt,
            provider="ollama",
            language=language,
            images=images,
        )
        actual_provider = "ollama"
        fallback_notice = "OpenAI was unavailable, so this answer came from local Ollama."

    result = {
        "selected_agent": selected_agent,
        "provider": actual_provider,
        "answer": answer
    }
    if fallback_notice:
        result["fallback_notice"] = fallback_notice
    if live_evidence is not None:
        result["evidence"] = live_evidence
    return result


async def stream_question(question: str, language: str, images: list[str] | None = None):
    selected_agent, prompt = _build_prompt(question, language)
    if selected_agent == "iam":
        prompt = _with_iam_evidence(prompt, await _iam_evidence(question))
    elif selected_agent == "soc":
        prompt = _with_security_evidence(prompt, await _security_evidence(question))
    if images:
        prompt += (
            "\n\nThe user attached screenshot(s). Inspect the visible content and any error text, "
            "state the most likely cause, and give the single best next step. Separate what is "
            "visible from assumptions. Keep the response under 90 words and use at most three bullets. "
            "Ask a follow-up only if the screenshot does not provide enough information to help."
        )
    async for text in stream_ollama(prompt, language, images):
        yield text
