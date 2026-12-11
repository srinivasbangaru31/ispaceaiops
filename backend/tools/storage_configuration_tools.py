from __future__ import annotations

from uuid import UUID

import httpx

from backend.azure_tools import get_credential

ARM = "https://management.azure.com"
API_VERSION = "2023-05-01"


def _validate_storage_resource_id(resource_id: str, subscription_id: str) -> None:
    prefix = f"/subscriptions/{subscription_id}/resourceGroups/"
    if not resource_id.casefold().startswith(prefix.casefold()) or "/providers/microsoft.storage/storageaccounts/" not in resource_id.casefold():
        raise ValueError("A storage account resource ID in the selected subscription is required.")


def _get(resource_id: str, subscription_id: str) -> dict:
    _validate_storage_resource_id(resource_id, subscription_id)
    token = get_credential().get_token("https://management.azure.com/.default").token
    response = httpx.get(f"{ARM}{resource_id}?api-version={API_VERSION}",
                         headers={"Authorization": f"Bearer {token}"}, timeout=30, trust_env=False)
    if response.status_code == 403:
        raise PermissionError("Storage configuration read is denied for this account. Check Reader access at the account or subscription scope.")
    response.raise_for_status()
    return response.json()


def _finding(title: str, severity: str, recommendation: str) -> dict:
    return {"title": title, "severity": severity, "recommendation": recommendation}


def assess_storage_configuration(subscription_id: str, resources: list[dict]) -> dict:
    try:
        UUID(subscription_id)
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("A valid Azure subscription ID is required.") from exc
    accounts = []
    failures = []
    omitted_count = max(0, len(resources) - 200)
    for resource in resources[:200]:
        rid = resource.get("resource_id") or resource.get("id")
        if not rid:
            continue
        try:
            _validate_storage_resource_id(str(rid), subscription_id)
            account = _get(str(rid), subscription_id)
            props = account.get("properties") or {}
            sku = account.get("sku") or {}
            network = props.get("networkAcls") or {}
            encryption = props.get("encryption") or {}
            services = encryption.get("services") or {}
            blob = props.get("blobServices", {}).get("default") or {}
            findings = []
            if props.get("allowBlobPublicAccess") is True:
                findings.append(_finding("Anonymous blob access is allowed", "High", "Disable account-level public blob access and confirm no application depends on anonymous containers."))
            if props.get("publicNetworkAccess") == "Enabled" and network.get("defaultAction") == "Allow":
                findings.append(_finding("Storage network access is broadly exposed", "High", "Restrict the storage firewall to approved networks or use private endpoints after validating client connectivity."))
            elif props.get("publicNetworkAccess") == "Enabled" and network.get("defaultAction") == "Deny":
                findings.append(_finding("Public endpoint is enabled with network ACL restrictions", "Low", "Review the allowed IP and virtual network rules and verify expected applications can connect."))
            if props.get("supportsHttpsTrafficOnly") is False:
                findings.append(_finding("Secure transfer is not enforced", "High", "Set secure transfer required after checking for clients that still use HTTP."))
            tls = props.get("minimumTlsVersion")
            if tls and tls not in {"TLS1_2", "TLS1_3"}:
                findings.append(_finding(f"Minimum TLS version is {tls}", "Medium", "Plan a client compatibility check and require TLS 1.2 or newer."))
            if services.get("blob", {}).get("enabled") and not blob.get("deleteRetentionPolicy", {}).get("enabled"):
                findings.append(_finding("Blob soft delete is not enabled", "Medium", "Assess recovery requirements and enable a suitable retention policy if supported by the workload."))
            accounts.append({
                "name": account.get("name"), "resource_id": account.get("id"),
                "resource_group": resource.get("resource_group"), "location": account.get("location"),
                "sku": sku.get("name"), "access_tier": props.get("accessTier"),
                "public_network_access": props.get("publicNetworkAccess", "Unavailable"),
                "public_blob_access_allowed": props.get("allowBlobPublicAccess"),
                "secure_transfer_required": props.get("supportsHttpsTrafficOnly"),
                "minimum_tls_version": tls, "network_default_action": network.get("defaultAction"),
                "network_rule_count": len(network.get("ipRules", [])) + len(network.get("virtualNetworkRules", [])),
                "private_endpoint_count": len(props.get("privateEndpointConnections", [])),
                "blob_soft_delete_enabled": blob.get("deleteRetentionPolicy", {}).get("enabled"),
                "blob_versioning_enabled": blob.get("isVersioningEnabled"),
                "encryption_key_source": encryption.get("keySource"),
                "findings": findings,
            })
        except Exception as exc:
            failures.append({"resource_id": rid, "error": str(exc)[:400]})
    return {
        "data_source": "Azure Resource Manager Storage Accounts API",
        "subscription_id": subscription_id,
        "account_count": len(accounts), "accounts": accounts,
        "failed_count": len(failures), "failures": failures, "omitted_count": omitted_count,
        "read_only": True,
        "limitations": ["Configuration fields absent from the ARM response are shown as unavailable; blob contents and storage keys are never read.",
                        "Capacity, usage-tier cost, and data-plane diagnostics require separate metrics or Log Analytics evidence and are not inferred from configuration."]
    }
