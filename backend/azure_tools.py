import logging
import json
import os
import shutil
import subprocess
import requests
import time
from pathlib import Path
from urllib.parse import quote
from urllib.parse import urlparse
from uuid import UUID
from concurrent.futures import ThreadPoolExecutor, as_completed

import httpx

from azure.core.credentials import AccessToken, AccessTokenInfo
from azure.core.exceptions import ClientAuthenticationError
from azure.identity import CredentialUnavailableError
from azure.core.pipeline.transport import RequestsTransport
from azure.mgmt.resource.resources import ResourceManagementClient
from azure.mgmt.compute import ComputeManagementClient

logger = logging.getLogger(__name__)
_AZURE_CLI_CREDENTIAL = None
PROJECT_ROOT = Path(__file__).resolve().parents[1]


class ProjectAzureCliCredential:
    """Read Azure CLI tokens from this project's profile without inheriting dead proxies."""

    def _get_access_token(self, scopes):
        if len(scopes) != 1:
            raise ClientAuthenticationError(message="Azure CLI credentials require exactly one scope.")
        scope = scopes[0]
        resource = scope.removesuffix("/.default").rstrip("/")
        if not resource.startswith("https://"):
            raise ClientAuthenticationError(message="Azure CLI received an unsupported token scope.")

        az_path = shutil.which("az.cmd") or shutil.which("az")
        if not az_path:
            raise CredentialUnavailableError(message="Azure CLI was not found on PATH.")

        environment = os.environ.copy()
        environment["AZURE_CONFIG_DIR"] = str(get_azure_cli_config_dir())
        environment["AZURE_LOGGING_ENABLE_LOG_FILE"] = "false"
        environment["AZURE_CORE_NO_COLOR"] = "true"
        for key in list(environment):
            if key.lower() in {"http_proxy", "https_proxy", "all_proxy"}:
                environment.pop(key, None)

        try:
            completed = subprocess.run(
                [az_path, "account", "get-access-token", "--resource", resource, "--output", "json"],
                check=True,
                capture_output=True,
                text=True,
                timeout=45,
                env=environment,
            )
            token_data = json.loads(completed.stdout)
            token = token_data.get("accessToken")
            expires_on = int(token_data.get("expires_on", 0))
            if not token or expires_on <= int(time.time()):
                raise ClientAuthenticationError(message="Azure CLI returned a missing or expired access token.")
            return token, expires_on
        except subprocess.CalledProcessError as exc:
            cli_error = str(exc.stderr or exc.stdout or "")
            if "AADSTS50005" in cli_error or "AADSTS53000" in cli_error:
                raise ClientAuthenticationError(
                    message="Microsoft Entra Conditional Access blocked this Azure CLI token flow. From the project root run `scripts/azure-login.ps1` to use browser sign-in; device-code sign-in may be blocked for Microsoft Graph."
                ) from exc
            raise ClientAuthenticationError(
                message="Azure CLI could not obtain a token. Check project-local sign-in, Conditional Access policy, and Microsoft Entra connectivity."
            ) from exc
        except (subprocess.TimeoutExpired, OSError, json.JSONDecodeError) as exc:
            # Do not include CLI output: it may contain identity or tenant details.
            raise ClientAuthenticationError(
                message="Azure CLI could not obtain a token. Check the project-local sign-in and network access to Microsoft Entra ID."
            ) from exc

    def get_token(self, *scopes, claims=None, tenant_id=None, **kwargs):
        if claims:
            raise ClientAuthenticationError(message="Azure CLI credential does not support claims challenges.")
        token, expires_on = self._get_access_token(scopes)
        return AccessToken(token, expires_on)

    def get_token_info(self, *scopes, options=None):
        token, expires_on = self._get_access_token(scopes)
        return AccessTokenInfo(token, expires_on)

    def close(self):
        return None


def get_azure_cli_config_dir() -> Path:
    configured = os.getenv("TECHOPS_AZURE_CONFIG_DIR", ".local/azure-cli").strip() or ".local/azure-cli"
    path = Path(configured)
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    path.mkdir(parents=True, exist_ok=True)
    return path


def get_azure_transport():
    """Use direct ARM egress; inherited development proxy is a dead localhost port."""
    session = requests.Session()
    session.trust_env = False
    return RequestsTransport(session=session)


def get_credential():
    global _AZURE_CLI_CREDENTIAL
    # AzureCliCredential starts an `az account get-access-token` child process.
    # The backend only needs the token output, not per-command log files, and
    # writing those files can fail when the CLI profile is read-only.
    os.environ["AZURE_LOGGING_ENABLE_LOG_FILE"] = "false"
    os.environ["AZURE_CONFIG_DIR"] = str(get_azure_cli_config_dir())
    if _AZURE_CLI_CREDENTIAL is None:
        _AZURE_CLI_CREDENTIAL = ProjectAzureCliCredential()
    return _AZURE_CLI_CREDENTIAL


def _run_azure_cli_json(arguments: str):
    """Run a fixed Azure CLI read command without creating CLI log files."""
    command = f"az {arguments}"
    environment = os.environ.copy()
    environment["AZURE_LOGGING_ENABLE_LOG_FILE"] = "false"
    environment["AZURE_CONFIG_DIR"] = str(get_azure_cli_config_dir())
    try:
        completed = subprocess.run(
            command,
            shell=True,
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
            env=environment,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        logger.exception("Azure CLI command failed: %s", command)
        raise RuntimeError(
            "Azure CLI could not read this app's project-local sign-in profile. Run "
            "`scripts/azure-login.ps1` "
            "from the project root, then refresh this page."
        ) from exc
    try:
        return json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("Azure CLI returned invalid JSON.") from exc


def get_current_subscription_id() -> str:
    account = _run_azure_cli_json("account show --output json")
    subscription_id = account.get("id")
    if not subscription_id:
        raise RuntimeError("No active Azure subscription. Run `az account set --subscription <id>`.")
    return subscription_id


def list_subscriptions():
    subscriptions = _run_azure_cli_json("account list --all --output json")
    if not subscriptions:
        raise RuntimeError(
            "This app's project-local Azure CLI profile has no signed-in subscriptions. "
            "Run `scripts/azure-login.ps1` "
            "from the project root, then refresh this page."
        )
    return [
        {
            "subscription_id": item.get("id") or item.get("subscriptionId"),
            "name": item.get("name") or item.get("displayName"),
            "state": str(item.get("state", "Unknown")),
            "tenant_id": item.get("tenantId"),
            "is_default": bool(item.get("isDefault", False)),
        }
        for item in subscriptions
        if item.get("id") or item.get("subscriptionId")
    ]


def list_resource_groups(subscription_id: str):
    credential = get_credential()

    client = ResourceManagementClient(credential, subscription_id, transport=get_azure_transport())

    return [
        {
            "name": group.name,
            "location": group.location
        }
        for group in client.resource_groups.list()
    ]


def list_virtual_machines(subscription_id: str):
    credential = get_credential()

    client = ComputeManagementClient(credential, subscription_id, transport=get_azure_transport())

    results = []

    # `expand=instanceView` is only accepted by list_all with a VM scale-set
    # filter. `status_only=true` is the subscription-wide API option that
    # includes runtime power states for regular VMs.
    for vm in client.virtual_machines.list_all(status_only="true"):
        power_state = "Unknown"

        if vm.instance_view and vm.instance_view.statuses:
            for status in vm.instance_view.statuses:
                if status.code and status.code.startswith("PowerState/"):
                    power_state = status.display_status or status.code
                    break

        results.append({
            "name": vm.name,
            "resource_id": vm.id,
            "location": vm.location,
            "resource_group": (
                vm.id.split("/")[4]
                if vm.id and len(vm.id.split("/")) > 4
                else None
            ),
            "power_state": power_state,
            "vm_size": vm.hardware_profile.vm_size
            if vm.hardware_profile else None
        })

    return results


def list_network_resources(subscription_id: str):
    """Return read-only inventory for common Azure operations resource types."""
    client = ResourceManagementClient(get_credential(), subscription_id, transport=get_azure_transport())

    def list_resources(resource_type: str):
        results = []
        for resource in client.resources.list(filter=f"resourceType eq '{resource_type}'"):
            resource_parts = (resource.id or "").split("/")
            results.append({
                "name": resource.name,
                "resource_group": resource_parts[4] if len(resource_parts) > 4 else None,
                "location": resource.location,
                "resource_id": resource.id,
                "type": resource.type or resource_type,
                "kind": getattr(resource, "kind", None),
            })
        return results

    resource_types = {
        "network_interfaces": "Microsoft.Network/networkInterfaces",
        "network_security_groups": "Microsoft.Network/networkSecurityGroups",
        "virtual_networks": "Microsoft.Network/virtualNetworks",
        "firewalls": "Microsoft.Network/azureFirewalls",
        "application_gateways": "Microsoft.Network/applicationGateways",
        "sql_servers": "Microsoft.Sql/servers",
        "storage_accounts": "Microsoft.Storage/storageAccounts",
        "app_services": "Microsoft.Web/sites",
    }
    result = {key: list_resources(resource_type) for key, resource_type in resource_types.items()}
    sites = list_resources("Microsoft.Web/sites")
    result["function_apps"] = [
        {**site, "service_type": "Function App"}
        for site in sites if "functionapp" in site.get("kind", "").lower()
    ]
    result["app_services"] = [
        {**site, "service_type": "App Service"}
        for site in sites if "functionapp" not in site.get("kind", "").lower()
    ]
    return result


def list_storage_accounts(subscription_id: str):
    """Return only storage account ARM metadata for the configuration review."""
    client = ResourceManagementClient(get_credential(), subscription_id, transport=get_azure_transport())
    output = []
    for resource in client.resources.list(filter="resourceType eq 'Microsoft.Storage/storageAccounts'"):
        parts = (resource.id or "").split("/")
        output.append({
            "name": resource.name,
            "resource_group": parts[4] if len(parts) > 4 else None,
            "location": resource.location,
            "resource_id": resource.id,
            "type": resource.type or "Microsoft.Storage/storageAccounts",
        })
    return output


def _arm_get_pages(url: str, token: str | None = None):
    token = token or get_credential().get_token("https://management.azure.com/.default").token
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    pages = []
    next_url = url
    with httpx.Client(timeout=30, trust_env=False) as client:
        while next_url:
            parsed = urlparse(next_url)
            if parsed.scheme != "https" or parsed.hostname != "management.azure.com":
                raise RuntimeError("Azure returned an invalid ARM pagination URL.")
            for attempt in range(4):
                response = client.get(next_url, headers=headers)
                if response.status_code not in {429, 500, 502, 503, 504} or attempt == 3:
                    break
                delay = response.headers.get("Retry-After")
                try:
                    wait_seconds = min(12, max(1, int(delay))) if delay else min(8, 2 ** attempt)
                except ValueError:
                    wait_seconds = min(8, 2 ** attempt)
                response.close()
                time.sleep(wait_seconds)
            response.raise_for_status()
            page = response.json()
            pages.extend(page.get("value", []))
            next_url = page.get("nextLink")
    return pages


def list_security_assessments(subscription_id: str):
    """List Defender for Cloud assessments and return actionable unhealthy findings."""
    try:
        UUID(subscription_id)
    except (ValueError, TypeError, AttributeError):
        raise ValueError("A valid Azure subscription ID is required.")
    url = (
        f"https://management.azure.com/subscriptions/{quote(subscription_id, safe='')}/"
        "providers/Microsoft.Security/assessments?api-version=2021-06-01&$expand=metadata"
    )
    output = []
    for item in _arm_get_pages(url):
        props = item.get("properties") or {}
        status = props.get("status") or {}
        if str(status.get("code", "")).lower() != "unhealthy":
            continue
        metadata = props.get("metadata") or {}
        resource = props.get("resourceDetails") or {}
        output.append({
            "name": props.get("displayName") or item.get("name"),
            "severity": metadata.get("severity", "Unknown"),
            "status": status.get("code", "Unhealthy"),
            "status_details": status.get("description"),
            "resource_id": resource.get("id"),
            "categories": metadata.get("categories", []),
            "description": metadata.get("description") or props.get("displayName"),
            "recommendation": metadata.get("remediationDescription") or "Review this recommendation in Microsoft Defender for Cloud and follow the resource-specific remediation guidance.",
            "implementation_effort": metadata.get("implementationEffort", "Unknown"),
        })
    priority = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
    output.sort(key=lambda finding: priority.get(str(finding["severity"]).lower(), 4))
    return {"subscription_id": subscription_id, "total_unhealthy": len(output), "findings": output, "source": "Microsoft Defender for Cloud assessments"}


def list_backup_inventory(subscription_id: str):
    """Read backup protection states from Recovery Services vaults (never return secrets)."""
    client = ResourceManagementClient(get_credential(), subscription_id, transport=get_azure_transport())
    vaults = [r for r in client.resources.list(filter="resourceType eq 'Microsoft.RecoveryServices/vaults'")]
    items = []
    vault_urls = []
    for vault in vaults:
        parts = (vault.id or "").split("/")
        if len(parts) < 9:
            continue
        resource_group, vault_name = parts[4], parts[-1]
        url = (
            "https://management.azure.com/subscriptions/" + quote(subscription_id, safe="")
            + "/resourceGroups/" + quote(resource_group, safe="")
            + "/providers/Microsoft.RecoveryServices/vaults/" + quote(vault_name, safe="")
            + "/backupProtectedItems?api-version=2025-08-01"
        )
        vault_urls.append((vault_name, resource_group, url))

    access_token = get_credential().get_token("https://management.azure.com/.default").token

    def collect_vault(vault_name: str, resource_group: str, url: str):
        result = []
        for item in _arm_get_pages(url, access_token):
            props = item.get("properties") or {}
            result.append({
                "vault": vault_name,
                "resource_group": resource_group,
                "name": props.get("friendlyName") or item.get("name"),
                "workload_type": props.get("workloadType"),
                "health": props.get("healthStatus") or props.get("protectionStatus"),
                "protection_state": props.get("protectionState"),
                "last_backup_status": props.get("lastBackupStatus"),
                "last_backup_time": props.get("lastBackupTime"),
                "last_recovery_point": props.get("lastRecoveryPoint"),
                "policy_id": props.get("policyId"),
            })
        return result

    failed_vaults = []
    with ThreadPoolExecutor(max_workers=6) as pool:
        futures = {
            pool.submit(collect_vault, name, group, url): name
            for name, group, url in vault_urls
        }
        for future in as_completed(futures):
            try:
                items.extend(future.result())
            except Exception:
                logger.exception("Could not read protected backup items for vault %s", futures[future])
                failed_vaults.append(futures[future])
    return {
        "subscription_id": subscription_id,
        "vault_count": len(vaults),
        "protected_items": items,
        "failed_vaults": failed_vaults,
        "partial": bool(failed_vaults),
    }


def list_app_service_backups(subscription_id: str, resource_id: str):
    """Return safe metadata for App Service backup history (never return SAS URLs)."""
    parts = resource_id.strip().split("/")
    if (len(parts) != 9 or parts[0] != "" or parts[1].lower() != "subscriptions"
            or parts[2].lower() != subscription_id.lower() or parts[3].lower() != "resourcegroups"
            or parts[5].lower() != "providers" or parts[6].lower() != "microsoft.web"
            or parts[7].lower() != "sites"):
        raise ValueError("Select an App Service or Function App from the current subscription.")
    url = (
        "https://management.azure.com/subscriptions/" + quote(subscription_id, safe="")
        + "/resourceGroups/" + quote(parts[4], safe="")
        + "/providers/Microsoft.Web/sites/" + quote(parts[8], safe="")
        + "/backups?api-version=2025-05-01"
    )
    backups = []
    for item in _arm_get_pages(url):
        props = item.get("properties") or {}
        backups.append({
            "name": props.get("name") or item.get("name"),
            "status": props.get("status", "Unknown"),
            "created": props.get("created"),
            "finished": props.get("finishedTimeStamp"),
            "last_restore": props.get("lastRestoreTimeStamp"),
            "size_bytes": props.get("sizeInBytes"),
            "scheduled": props.get("scheduled"),
        })
    return {"resource_id": resource_id, "backups": backups}
