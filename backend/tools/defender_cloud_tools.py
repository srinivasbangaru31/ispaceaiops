"""Read-only Microsoft Defender for Cloud intelligence collection."""
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import quote
from uuid import UUID

import httpx

from backend.azure_tools import _arm_get_pages, get_credential, list_subscriptions

logger = logging.getLogger(__name__)
ARM = "https://management.azure.com"
ARG_QUERY = "https://management.azure.com/providers/Microsoft.ResourceGraph/resources?api-version=2024-04-01"
API_VERSIONS = {
    "secure_scores": ("Microsoft.Security/secureScores", "2020-01-01"),
    "secure_score_controls": ("Microsoft.Security/secureScoreControls", "2020-01-01"),
    "assessments": ("Microsoft.Security/assessments", "2021-06-01"),
    "alerts": ("Microsoft.Security/alerts", "2022-01-01"),
    "compliance_standards": ("Microsoft.Security/regulatoryComplianceStandards", "2019-01-01-preview"),
    "compliance_controls": ("Microsoft.Security/regulatoryComplianceControls", "2019-01-01-preview"),
    "defender_plans": ("Microsoft.Security/pricings", "2024-01-01"),
    "attack_paths": ("Azure Resource Graph", "2024-04-01"),
    "resource_inventory": ("Azure Resource Graph", "2024-04-01"),
    "incidents": ("Microsoft Graph Security /security/incidents", "v1.0"),
}
SEVERITIES = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "informational": "Informational"}


def _validate_subscription(subscription_id: str) -> None:
    try:
        UUID(subscription_id)
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("A valid Azure subscription ID is required.") from exc


def _resource_context(resource_id: str | None) -> dict:
    """Extract resource identity from a source-provided Azure Resource Manager ID."""
    empty = {"subscription_id": None, "resource_group": None, "resource_name": None, "resource_type": None, "service_name": None}
    if not isinstance(resource_id, str) or not resource_id.startswith("/"):
        return empty
    parts = [part for part in resource_id.split("/") if part]
    lowered = [part.casefold() for part in parts]
    sub = parts[lowered.index("subscriptions") + 1] if "subscriptions" in lowered and lowered.index("subscriptions") + 1 < len(parts) else None
    group = parts[lowered.index("resourcegroups") + 1] if "resourcegroups" in lowered and lowered.index("resourcegroups") + 1 < len(parts) else None
    if "providers" not in lowered:
        return {**empty, "subscription_id": sub, "resource_group": group, "resource_name": parts[-1] if parts else None}
    provider_index = lowered.index("providers") + 1
    provider = parts[provider_index] if provider_index < len(parts) else None
    kind = parts[provider_index + 1] if provider_index + 1 < len(parts) else None
    name = parts[provider_index + 2] if provider_index + 2 < len(parts) else (parts[-1] if parts else None)
    resource_type = f"{provider}/{kind}" if provider and kind else None
    return {"subscription_id": sub, "resource_group": group, "resource_name": name, "resource_type": resource_type, "service_name": resource_type or provider}


def _find_arm_id(value) -> str | None:
    if isinstance(value, str):
        return value if value.casefold().startswith("/subscriptions/") else None
    if isinstance(value, dict):
        for key in ("azureResourceId", "resourceId", "resource_id", "id"):
            found = _find_arm_id(value.get(key))
            if found:
                return found
        for child in value.values():
            found = _find_arm_id(child)
            if found:
                return found
    if isinstance(value, list):
        for child in value:
            found = _find_arm_id(child)
            if found:
                return found
    return None


def _read_resources(subscription_id: str, provider_path: str, api_version: str) -> list[dict]:
    _validate_subscription(subscription_id)
    url = f"{ARM}/subscriptions/{quote(subscription_id, safe='')}/providers/{provider_path}?api-version={quote(api_version, safe='-')}"
    rows = _arm_get_pages(url)
    unique = {}
    for row in rows:
        unique[str(row.get("id") or row.get("name") or len(unique)).casefold()] = row
    return list(unique.values())


def _scores(subscription_id: str) -> list[dict]:
    rows = _read_resources(subscription_id, "Microsoft.Security/secureScores", "2020-01-01")
    output = []
    for row in rows:
        props = row.get("properties") or {}
        score = props.get("score") or {}
        output.append({"name": row.get("name"), "display_name": props.get("displayName"), "current": score.get("current"), "maximum": score.get("max"), "percentage": score.get("percentage"), "weight": props.get("weight"), "resource_id": row.get("id")})
    return output


def _controls(subscription_id: str) -> list[dict]:
    rows = _read_resources(subscription_id, "Microsoft.Security/secureScoreControls", "2020-01-01")
    output = []
    for row in rows:
        props = row.get("properties") or {}
        score = props.get("score") or {}
        output.append({"name": row.get("name"), "display_name": props.get("displayName"), "healthy_resources": props.get("healthyResourceCount"), "unhealthy_resources": props.get("unhealthyResourceCount"), "not_applicable_resources": props.get("notApplicableResourceCount"), "current_score": score.get("current"), "maximum_score": score.get("max"), "score_percentage": score.get("percentage"), "control_type": props.get("controlType"), "resource_id": row.get("id")})
    return output


def _assessments(subscription_id: str) -> list[dict]:
    rows = _read_resources(subscription_id, "Microsoft.Security/assessments", "2021-06-01")
    output = []
    for row in rows:
        props = row.get("properties") or {}
        status = props.get("status") or {}
        metadata = props.get("metadata") or {}
        raw_severity = metadata.get("severity") or metadata.get("riskLevel")
        normalized = SEVERITIES.get(str(raw_severity).casefold(), "Unknown / Unclassified")
        details = props.get("resourceDetails") or {}
        resource_id = details.get("id")
        output.append({"id": row.get("id"), "name": props.get("displayName") or row.get("name"), "assessment_key": row.get("name"), "assessment_type": metadata.get("assessmentType"), "source_severity": raw_severity, "normalized_severity": normalized, "status": status.get("code", "Unknown"), "status_description": status.get("description"), "resource_id": resource_id, **_resource_context(resource_id), "categories": metadata.get("categories") or [], "subcategories": metadata.get("subcategories") or [], "description": metadata.get("description") or props.get("displayName"), "recommendation": metadata.get("remediationDescription"), "implementation_effort": metadata.get("implementationEffort"), "risk_level": metadata.get("riskLevel"), "risk_factors": metadata.get("riskFactors"), "first_detected": props.get("timeGenerated"), "last_assessed": props.get("statusChangeDate") or props.get("timeGenerated"), "policy_definition_id": metadata.get("policyDefinitionId"), "policy_definition_name": metadata.get("policyDefinitionName"), "portal_link": metadata.get("portalLink"), "business_risk": None, "risk_classification_method": "Not calculated; source assessment metadata preserved", "confirmed_impact": "Not established by this assessment record", "potential_impact": "Requires validation against resource exposure, data sensitivity, compensating controls, and business context"})
    return output


def _alerts(subscription_id: str) -> list[dict]:
    rows = _read_resources(subscription_id, "Microsoft.Security/alerts", "2022-01-01")
    output = []
    for row in rows:
        props = row.get("properties") or {}
        raw_resource = props.get("resourceIdentifiers") or props.get("entities")
        resource_id = _find_arm_id(raw_resource)
        output.append({"id": props.get("systemAlertId") or row.get("name"), "name": props.get("alertDisplayName") or row.get("name"), "alert_type": props.get("alertType"), "source_severity": props.get("severity"), "normalized_severity": SEVERITIES.get(str(props.get("severity", "")).casefold(), "Unknown / Unclassified"), "status": props.get("status", "Unknown"), "detection_source": props.get("vendorName") or props.get("productName"), "time_generated": props.get("startTimeUtc") or props.get("timeGeneratedUtc"), "last_activity": props.get("endTimeUtc"), "compromised_entity": props.get("compromisedEntity"), "resource_id": resource_id or raw_resource, **_resource_context(resource_id), "description": props.get("description"), "intent": props.get("intent"), "remediation_steps": props.get("remediationSteps"), "supporting_evidence": props.get("supportingEvidence"), "techniques": props.get("techniques"), "alert_uri": props.get("alertUri") or props.get("alertURI"), "source_id": row.get("id"), "confirmed_business_impact": "Not determined from alert metadata alone"})
    return output


def _compliance(subscription_id: str) -> list[dict]:
    rows = _read_resources(subscription_id, "Microsoft.Security/regulatoryComplianceStandards", "2019-01-01-preview")
    output = []
    for row in rows:
        props = row.get("properties") or {}
        output.append({"name": row.get("name"), "display_name": props.get("displayName"), "state": props.get("state", "Unknown"), "passed_controls": props.get("passedControls"), "failed_controls": props.get("failedControls"), "skipped_controls": props.get("skippedControls"), "unsupported_controls": props.get("unsupportedControls"), "resource_id": row.get("id")})
    return output


def _compliance_controls(subscription_id: str) -> list[dict]:
    standards = _compliance(subscription_id)
    output = []
    for standard in standards:
        standard_id = str(standard.get("name") or "")
        if not standard_id:
            continue
        path = f"Microsoft.Security/regulatoryComplianceStandards/{quote(standard_id, safe='')}/regulatoryComplianceControls"
        for row in _read_resources(subscription_id, path, "2019-01-01-preview"):
            props = row.get("properties") or {}
            output.append({"standard_id": standard_id, "standard_name": standard.get("display_name"), "control_id": row.get("name"), "control_name": props.get("displayName") or row.get("name"), "description": props.get("description"), "status": props.get("state", "Unknown"), "passed_assessments": props.get("passedAssessments"), "failed_assessments": props.get("failedAssessments"), "skipped_assessments": props.get("skippedAssessments"), "resource_id": row.get("id")})
    return output


def _defender_plans(subscription_id: str) -> list[dict]:
    rows = _read_resources(subscription_id, "Microsoft.Security/pricings", "2024-01-01")
    output = []
    for row in rows:
        props = row.get("properties") or {}
        output.append({"plan": row.get("name"), "pricing_tier": props.get("pricingTier"), "coverage_status": props.get("resourcesCoverageStatus"), "sub_plan": props.get("subPlan"), "extensions": props.get("extensions") or [], "inherited": props.get("inherited"), "enforce": props.get("enforce"), "resource_id": row.get("id")})
    return output


def _incidents() -> list[dict]:
    """Fetch tenant-scoped XDR incidents with related alerts and safe resource context."""
    token = get_credential().get_token("https://graph.microsoft.com/.default").token
    next_url = "https://graph.microsoft.com/v1.0/security/incidents?$top=100&$expand=alerts"
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    incidents, seen = [], set()
    with httpx.Client(timeout=45, trust_env=False) as client:
        for _ in range(1000):
            if not next_url.startswith("https://graph.microsoft.com/"):
                raise RuntimeError("Microsoft Graph returned an unexpected pagination URL.")
            response = client.get(next_url, headers=headers)
            response.raise_for_status()
            page = response.json()
            for item in page.get("value", []):
                incident_id = str(item.get("id") or "")
                if not incident_id or incident_id in seen:
                    continue
                seen.add(incident_id)
                related_alerts = item.get("alerts") or []
                affected = []
                for alert in related_alerts:
                    for evidence in alert.get("evidence", []) or []:
                        resource_id = _find_arm_id(evidence)
                        context = _resource_context(resource_id)
                        host = evidence.get("hostName") or evidence.get("deviceDnsName")
                        record = {
                            "resource_id": resource_id,
                            "resource_name": host or context.get("resource_name") or evidence.get("resourceName"),
                            "resource_group": context.get("resource_group") or evidence.get("resourceGroup"),
                            "subscription_id": context.get("subscription_id") or evidence.get("subscriptionId"),
                            "resource_type": context.get("resource_type") or evidence.get("resourceType"),
                            "service_name": context.get("service_name") or evidence.get("serviceName") or ("Virtual Machine" if host else None),
                        }
                        if any(record.values()) and record not in affected:
                            affected.append(record)
                def sole(field):
                    values = list(dict.fromkeys(str(resource[field]) for resource in affected if resource.get(field)))
                    return values[0] if len(values) == 1 else None
                severity = item.get("severity")
                incidents.append({
                    "id": incident_id,
                    "name": item.get("displayName"),
                    "description": item.get("description"),
                    "summary": item.get("summary"),
                    "source_severity": severity,
                    "normalized_severity": SEVERITIES.get(str(severity or "").casefold(), "Unknown / Unclassified"),
                    "status": item.get("status"),
                    "classification": item.get("classification"),
                    "determination": item.get("determination"),
                    "created_at": item.get("createdDateTime"),
                    "last_updated": item.get("lastUpdateDateTime"),
                    "incident_url": item.get("incidentWebUrl"),
                    "tenant_id": item.get("tenantId"),
                    "subscription_id": sole("subscription_id"),
                    "resource_group": sole("resource_group"),
                    "resource_name": sole("resource_name"),
                    "resource_type": sole("resource_type"),
                    "service_name": sole("service_name"),
                    "affected_resources": affected,
                    "affected_resource_count": len(affected),
                    "alerts": [{"id": alert.get("id"), "name": alert.get("title"), "source_severity": alert.get("severity"), "normalized_severity": SEVERITIES.get(str(alert.get("severity") or "").casefold(), "Unknown / Unclassified"), "status": alert.get("status"), "service_source": alert.get("serviceSource"), "detection_source": alert.get("detectionSource"), "category": alert.get("category"), "created_at": alert.get("createdDateTime"), "last_activity": alert.get("lastActivityDateTime"), "recommended_actions": alert.get("recommendedActions"), "mitre_techniques": alert.get("mitreTechniques")} for alert in related_alerts],
                    "record_scope": "Tenant-wide Microsoft Graph Security visibility; affected subscription is shown only when the API evidence identifies one.",
                })
            next_url = page.get("@odata.nextLink")
            if not next_url:
                return incidents
    raise RuntimeError("Microsoft Graph incident pagination exceeded the safety limit.")


def _arg_query(subscription_id: str, query: str) -> list[dict]:
    _validate_subscription(subscription_id)
    token = get_credential().get_token("https://management.azure.com/.default").token
    body = {"subscriptions": [subscription_id], "query": query, "options": {"$top": 1000}}
    output = []
    seen = set()
    with httpx.Client(timeout=45, trust_env=False) as client:
        for _ in range(1000):
            for attempt in range(4):
                response = client.post(ARG_QUERY, json=body, headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
                if response.status_code not in {429, 500, 502, 503, 504} or attempt == 3:
                    break
                import time
                try:
                    delay = min(12, max(1, int(response.headers.get("Retry-After", "2"))))
                except ValueError:
                    delay = min(8, 2 ** attempt)
                response.close()
                time.sleep(delay)
            response.raise_for_status()
            page = response.json()
            for item in page.get("data", []):
                key = str(item.get("id") or item.get("name") or repr(item)).casefold()
                if key not in seen:
                    seen.add(key)
                    output.append(item)
            token_value = page.get("$skipToken") or page.get("skipToken")
            if not token_value:
                truncated = str(page.get("resultTruncated", "false")).casefold() in {"true", "1"}
                if truncated:
                    raise RuntimeError("Azure Resource Graph truncated results without returning a continuation token; refusing to report an incomplete inventory as complete.")
                return output
            body["options"]["$skipToken"] = token_value
    raise RuntimeError("Azure Resource Graph pagination exceeded the safety limit; results are incomplete.")


def _resource_inventory(subscription_id: str) -> list[dict]:
    return _arg_query(subscription_id, "Resources | project id, name, type, location, resourceGroup, subscriptionId | order by id asc")


def _attack_paths(subscription_id: str) -> list[dict]:
    _validate_subscription(subscription_id)
    return _arg_query(subscription_id, 'securityresources | where type =~ "microsoft.security/attackpaths" | project id, name, type, subscriptionId, resourceGroup, location, properties | order by id asc')


COLLECTORS = {
    "secure_scores": _scores,
    "secure_score_controls": _controls,
    "assessments": _assessments,
    "alerts": _alerts,
    "compliance_standards": _compliance,
    "compliance_controls": _compliance_controls,
    "defender_plans": _defender_plans,
    "attack_paths": _attack_paths,
    "resource_inventory": _resource_inventory,
}


def _collect_one(subscription: dict) -> dict:
    sid = str(subscription.get("subscription_id") or "")
    result = {"subscription_id": sid, "subscription_name": subscription.get("name"), "sources": {}, "source_status": {}, "failures": []}

    def collect(name: str, collector):
        try:
            rows = collector(sid)
            return name, rows, None
        except Exception as exc:
            status = getattr(getattr(exc, "response", None), "status_code", None)
            logger.warning("Defender %s query failed for subscription %s (HTTP %s, %s)", name, sid, status, type(exc).__name__)
            if name == "incidents" and status == 403:
                message = "Microsoft Graph denied incident access (HTTP 403). The signed-in identity needs Microsoft Graph delegated SecurityIncident.Read.All consent and a supported Security Reader, Global Reader, Security Operator, or Security Administrator role."
            elif name == "incidents" and status == 401:
                message = "Microsoft Graph incident access needs a valid Graph sign-in token and SecurityIncident.Read.All consent."
            else:
                message = f"Could not retrieve {name}. Check Security Reader access, Defender plan/API availability, resource-provider configuration, or retry if Azure returned a transient error."
            return name, [], {"http_status": status, "error_type": type(exc).__name__, "message": message}

    with ThreadPoolExecutor(max_workers=min(4, len(COLLECTORS))) as pool:
        futures = [pool.submit(collect, name, collector) for name, collector in COLLECTORS.items()]
        for future in as_completed(futures):
            name, rows, failure = future.result()
            api_name, api_version = API_VERSIONS[name]
            source_rows = []
            for row in rows:
                if name == "resource_inventory":
                    context = _resource_context(row.get("id"))
                    row = {**row, "resource_id": row.get("id"), "resource_name": row.get("name"), "resource_group": row.get("resourceGroup") or context.get("resource_group"), "resource_type": row.get("type"), "service_name": row.get("type"), "region": row.get("location")}
                source_rows.append({**row, "data_source": "Microsoft Defender for Cloud" if name not in {"resource_inventory", "attack_paths"} else "Azure Resource Graph", "api_name": api_name, "api_version": api_version, "tenant_id": subscription.get("tenant_id"), "subscription_id": sid, "subscription_name": subscription.get("name"), "collected_at_utc": datetime.now(timezone.utc).isoformat(), "reporting_period": "Point-in-time collection", "collection_status": "available", "data_freshness": "Live API retrieval"})
            rows = source_rows
            result["sources"][name] = rows
            if failure:
                result["source_status"][name] = {"status": "unavailable", "http_status": failure["http_status"]}
                result["failures"].append({"source": name, **failure})
            else:
                result["source_status"][name] = {"status": "available", "count": len(rows)}
    return result


def collect_security_intelligence(subscription_id: str | None = None) -> dict:
    """Read real Defender evidence for one subscription or all CLI-visible subscriptions."""
    subscriptions = list_subscriptions()
    if subscription_id:
        _validate_subscription(subscription_id)
        selected = [sub for sub in subscriptions if str(sub.get("subscription_id", "")).casefold() == subscription_id.casefold()]
        if not selected:
            raise PermissionError("The selected subscription is not visible to the current Azure CLI identity.")
    else:
        selected = subscriptions
    if not selected:
        return {"subscriptions": [], "collected_at_utc": datetime.now(timezone.utc).isoformat(), "read_only": True, "limitations": ["No Azure subscriptions are visible to the signed-in identity."]}
    results = []
    with ThreadPoolExecutor(max_workers=min(3, len(selected))) as pool:
        futures = {pool.submit(_collect_one, sub): sub for sub in selected}
        for future in as_completed(futures):
            results.append(future.result())
    results.sort(key=lambda row: row.get("subscription_name") or row["subscription_id"])
    source_names = list(COLLECTORS)
    aggregate = {name: [dict(row, subscription_id=sub["subscription_id"], subscription_name=sub.get("subscription_name")) for sub in results for row in sub["sources"].get(name, [])] for name in source_names}
    source_status = {name: {"available_subscriptions": sum(sub["source_status"].get(name, {}).get("status") == "available" for sub in results), "unavailable_subscriptions": sum(sub["source_status"].get(name, {}).get("status") != "available" for sub in results), "record_count": len(aggregate[name])} for name in source_names}
    failures = [dict(failure, subscription_id=sub["subscription_id"], subscription_name=sub.get("subscription_name")) for sub in results for failure in sub["failures"]]
    incident_error = None
    try:
        tenant_incidents = _incidents()
        aggregate["incidents"] = [{**row, "data_source": "Microsoft Graph Security", "api_name": "security/incidents?$expand=alerts", "api_version": "v1.0", "tenant_id": selected[0].get("tenant_id"), "collected_at_utc": datetime.now(timezone.utc).isoformat(), "reporting_period": "Incidents currently retained and visible to this identity", "collection_status": "available", "data_freshness": "Live API retrieval"} for row in tenant_incidents]
        source_status["incidents"] = {"scope": "tenant", "available_subscriptions": 1, "unavailable_subscriptions": 0, "record_count": len(tenant_incidents), "status": "available"}
    except Exception as exc:
        status = getattr(getattr(exc, "response", None), "status_code", None)
        incident_error = {"source": "incidents", "http_status": status, "error_type": type(exc).__name__, "message": "Microsoft Graph incident records could not be retrieved. This source is separate from the Defender for Cloud alerts API."}
        if status == 403:
            incident_error["message"] = "Microsoft Graph denied incident access (HTTP 403). Grant Microsoft Graph delegated SecurityIncident.Read.All consent to the signed-in identity and ensure it has a supported Security Reader, Global Reader, Security Operator, or Security Administrator role."
        elif status == 401:
            incident_error["message"] = "Microsoft Graph incident access needs a valid Graph sign-in token and SecurityIncident.Read.All consent."
        logger.warning("Microsoft Graph incidents query failed (HTTP %s, %s)", status, type(exc).__name__)
        aggregate["incidents"] = []
        source_status["incidents"] = {"scope": "tenant", "available_subscriptions": 0, "unavailable_subscriptions": 1, "record_count": 0, "status": "unavailable"}
        failures.append(incident_error)
    limitations = ["Secure score and recommendation values are returned as source-reported; no unsupported aggregate score is calculated.", "Microsoft Graph incidents are tenant-scoped and require SecurityIncident.Read.All consent; Microsoft Sentinel is not collected by this integration.", "Cloud Security Explorer custom queries, dedicated sensitive-data classification, and DevOps security are not collected by this Azure Resource Manager integration.", "Attack paths come from the documented Azure Resource Graph securityresources query and may be empty when the feature is unlicensed, not enabled, or unavailable."]
    return {"subscription_count": len(selected), "subscriptions": results, "sources": aggregate, "source_status": source_status, "failures": failures, "collected_at_utc": datetime.now(timezone.utc).isoformat(), "read_only": True, "limitations": limitations}
