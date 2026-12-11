"""Read-only Entra ID and Azure RBAC inventory using the project's Azure CLI identity."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import requests
from azure.core.exceptions import HttpResponseError

from azure.mgmt.resource.resources import ResourceManagementClient

from backend.azure_tools import get_azure_transport, get_credential, get_current_subscription_id, list_subscriptions

logger = logging.getLogger(__name__)
GRAPH = "https://graph.microsoft.com/v1.0"
ARM = "https://management.azure.com"
IST = timezone(timedelta(hours=5, minutes=30), name="IST")
TIMEOUT = 30
MAX_ROWS = 5000


class IdentityAccessError(RuntimeError):
    def __init__(self, message: str, status_code: int = 502, permission: str | None = None):
        super().__init__(message)
        self.status_code = status_code
        self.permission = permission


def _session() -> requests.Session:
    session = requests.Session()
    session.trust_env = False
    return session


def _headers(resource: str) -> dict[str, str]:
    try:
        token = get_credential().get_token(f"{resource}/.default").token
    except Exception as exc:
        message = str(exc)
        if "Conditional Access blocked" not in message:
            message = "Azure CLI could not obtain a token for this read-only identity query. Sign in with the project-local Azure CLI profile and verify Microsoft Entra connectivity."
        raise IdentityAccessError(message, 503) from exc
    return {"Authorization": f"Bearer {token}", "Accept": "application/json"}


def _pages(url: str, headers: dict[str, str], host: str, *, params: dict | None = None, limit: int = MAX_ROWS) -> list[dict]:
    rows: list[dict] = []
    session = _session()
    while url and len(rows) < limit:
        parsed = urlparse(url)
        if parsed.scheme != "https" or parsed.hostname != host:
            raise IdentityAccessError("The identity API returned an invalid pagination address.")
        try:
            response = session.get(url, params=params, headers=headers, timeout=TIMEOUT)
        except requests.RequestException as exc:
            raise IdentityAccessError("Could not connect to the Microsoft identity or Azure management API.", 503) from exc
        params = None
        if response.status_code in (401, 403):
            permission = "AuditLog.Read.All" if "/auditLogs/" in url else "User.Read.All, GroupMember.Read.All, RoleManagement.Read.Directory, or Policy.Read.All as appropriate"
            raise IdentityAccessError(f"Identity API access was denied (HTTP {response.status_code}). Check delegated Graph consent and the required directory role. Missing permission may include {permission}.", 403, permission)
        if response.status_code == 429:
            raise IdentityAccessError("Microsoft throttled this identity query. Wait briefly and retry.", 429)
        if not response.ok:
            logger.warning("Identity API request failed with HTTP %s", response.status_code)
            raise IdentityAccessError(f"Identity API request failed (HTTP {response.status_code}). Verify API support and permissions.", 502)
        try:
            payload = response.json()
        except ValueError as exc:
            raise IdentityAccessError("The identity API returned invalid JSON.") from exc
        rows.extend(payload.get("value", []))
        url = payload.get("@odata.nextLink") or payload.get("nextLink")
    return rows[:limit]


def _graph_rows(path: str, params: dict | None = None, limit: int = MAX_ROWS) -> list[dict]:
    return _pages(f"{GRAPH}/{path.lstrip('/')}", _headers("https://graph.microsoft.com"), "graph.microsoft.com", params=params, limit=limit)


def _graph_object(path: str) -> dict:
    url = f"{GRAPH}/{path.lstrip('/')}"
    response = _session().get(url, headers=_headers("https://graph.microsoft.com"), timeout=TIMEOUT)
    if response.status_code in (401, 403):
        raise IdentityAccessError("Microsoft Graph denied this user lookup. Verify User.Read.All or Directory.Read.All consent.", 403)
    if response.status_code == 404:
        raise IdentityAccessError("Microsoft Graph did not find the selected user.", 404)
    if response.status_code == 429:
        raise IdentityAccessError("Microsoft throttled this identity query. Wait briefly and retry.", 429)
    if not response.ok:
        raise IdentityAccessError(f"Microsoft Graph user lookup failed (HTTP {response.status_code}).", 502)
    return response.json()


def _scope(subscription_id: str) -> str:
    available = {str(row.get("subscription_id", "")).casefold() for row in list_subscriptions()}
    if subscription_id.casefold() not in available:
        raise IdentityAccessError("The selected subscription is not visible to the current Azure CLI identity.", 403)
    return f"/subscriptions/{subscription_id}"


def _arm_rows(subscription_id: str, provider_path: str) -> list[dict]:
    scope = _scope(subscription_id)
    url = f"{ARM}{scope}/providers/{provider_path}"
    return _pages(url, _headers("https://management.azure.com"), "management.azure.com", params={"api-version": "2022-04-01"})


def _metadata(subscription_id: str, source: str, limitations: list[str] | None = None) -> dict:
    subscriptions = list_subscriptions()
    sub = next((row for row in subscriptions if str(row.get("subscription_id", "")).casefold() == subscription_id.casefold()), {})
    return {
        "subscription_id": subscription_id,
        "subscription_name": sub.get("name"),
        "tenant_id": sub.get("tenant_id"),
        "source": source,
        "collected_at": datetime.now(IST).isoformat(),
        "read_only": True,
        "limitations": limitations or [],
    }


def list_entra_users(subscription_id: str, search: str = "", limit: int = 1000, offset: int = 0) -> dict:
    _scope(subscription_id)
    if not 1 <= limit <= 1000 or not 0 <= offset <= 5000:
        raise ValueError("User page size must be 1–1000 and offset 0–5000.")
    rows = _graph_rows("users", {"$select": "id,displayName,userPrincipalName,accountEnabled,userType,department,createdDateTime", "$top": "999"})
    needle = search.strip().casefold()
    if needle:
        rows = [row for row in rows if needle in " ".join(str(row.get(key, "")) for key in ("id", "displayName", "userPrincipalName", "department", "userType")).casefold()]
    total = len(rows)
    return {**_metadata(subscription_id, "Microsoft Graph /users", ["Directory users belong to the signed-in Entra tenant; subscription selection does not change the tenant."]),
            "users": rows[offset:offset + limit], "count": len(rows[offset:offset + limit]), "total": total, "limit": limit, "offset": offset}


def list_entra_groups(subscription_id: str, search: str = "", limit: int = 1000) -> dict:
    _scope(subscription_id)
    if not 1 <= limit <= 1000:
        raise ValueError("Group limit must be 1–1000.")
    rows = _graph_rows("groups", {"$select": "id,displayName,description,groupTypes,securityEnabled,mailEnabled,membershipRule", "$top": "999"}, limit=limit)
    needle = search.strip().casefold()
    if needle:
        rows = [row for row in rows if needle in " ".join(str(row.get(k, "")) for k in ("id", "displayName", "description")).casefold()]
    return {**_metadata(subscription_id, "Microsoft Graph /groups"), "groups": rows, "count": len(rows)}


def get_user_groups(subscription_id: str, user_id: str) -> dict:
    _scope(subscription_id)
    import re
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", user_id):
        raise ValueError("A valid Entra user object ID is required.")
    rows = _graph_rows(f"users/{user_id}/transitiveMemberOf/microsoft.graph.group", {"$select": "id,displayName,description,securityEnabled", "$top": "999"})
    return {**_metadata(subscription_id, "Microsoft Graph transitive group membership", ["Hidden or inaccessible groups can be omitted by Microsoft Graph."]),
            "user_id": user_id, "groups": rows, "count": len(rows)}


def list_group_members(subscription_id: str, group_id: str, limit: int = 1000) -> dict:
    _scope(subscription_id)
    import re
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", group_id) or not 1 <= limit <= 1000:
        raise ValueError("Provide a group object ID and a limit from 1 to 1000.")
    rows = _graph_rows(f"groups/{group_id}/members", {"$select": "id,displayName,userPrincipalName,userType", "$top": "999"}, limit=limit)
    return {**_metadata(subscription_id, "Microsoft Graph group members", ["Hidden membership may require Member.Read.Hidden; non-user object members are included when Graph returns them."]),
            "group_id": group_id, "members": rows, "count": len(rows)}


def list_azure_role_assignments(subscription_id: str) -> dict:
    _scope(subscription_id)
    assignments = _arm_rows(subscription_id, "Microsoft.Authorization/roleAssignments")
    definitions = _arm_rows(subscription_id, "Microsoft.Authorization/roleDefinitions")
    roles = {str(row.get("id", "")).casefold(): (row.get("properties") or {}).get("roleName") for row in definitions}
    rows = []
    for item in assignments:
        props = item.get("properties") or {}
        role_id = str(props.get("roleDefinitionId", ""))
        rows.append({"assignment_id": item.get("id"), "principal_id": props.get("principalId"),
                     "principal_type": props.get("principalType"), "role_name": roles.get(role_id.casefold(), role_id.rsplit("/", 1)[-1]),
                     "role_definition_id": role_id, "scope": props.get("scope"), "condition": props.get("condition"),
                     "created_on": props.get("createdOn"), "updated_on": props.get("updatedOn"), "assignment_type": "Azure RBAC control plane"})
    return {**_metadata(subscription_id, "Azure Resource Manager roleAssignments and roleDefinitions", ["Assignment listing is scoped to the selected subscription. This is not a complete effective-access evaluation; data-plane access, deny assignments, PIM eligibility, and management-group inheritance are not resolved."]),
            "role_assignments": rows, "count": len(rows)}


def _bounded_graph_audit(subscription_id: str, path: str, days: int, limit: int, filter_field: str) -> dict:
    _scope(subscription_id)
    if not 1 <= days <= 30 or not 1 <= limit <= 500:
        raise ValueError("Choose a 1–30 day window and a 1–500 record limit.")
    start = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds").replace("+00:00", "Z")
    rows = _graph_rows(path, {"$filter": f"{filter_field} ge {start}", "$orderby": f"{filter_field} desc", "$top": str(min(limit, 100))}, limit=limit)
    return {**_metadata(subscription_id, f"Microsoft Graph /{path}", ["Results are limited by tenant retention, Graph permissions, and the requested lookback. No rows do not prove that no event occurred."]),
            "period": {"from_utc": start, "days": days}, "records": rows, "count": len(rows)}


def list_sign_ins(subscription_id: str, days: int = 7, limit: int = 100) -> dict:
    return _bounded_graph_audit(subscription_id, "auditLogs/signIns", days, limit, "createdDateTime")


def list_directory_audits(subscription_id: str, days: int = 7, limit: int = 100) -> dict:
    return _bounded_graph_audit(subscription_id, "auditLogs/directoryAudits", days, limit, "activityDateTime")


def list_conditional_access(subscription_id: str) -> dict:
    _scope(subscription_id)
    rows = _graph_rows("identity/conditionalAccess/policies", {"$select": "id,displayName,state,createdDateTime,modifiedDateTime,conditions,grantControls,sessionControls", "$top": "999"})
    return {**_metadata(subscription_id, "Microsoft Graph Conditional Access policies", ["Policy definitions do not establish which users were actually challenged or passed MFA."]), "policies": rows, "count": len(rows)}


def list_user_authentication_methods(subscription_id: str, user_id: str) -> dict:
    import re
    _scope(subscription_id)
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", user_id):
        raise ValueError("A valid Entra user object ID is required.")
    rows = _graph_rows(f"users/{user_id}/authentication/methods", limit=100)
    methods = [{"method_type": str(row.get("@odata.type", "Unknown")).rsplit(".", 1)[-1], "method_id": row.get("id")} for row in rows]
    return {**_metadata(subscription_id, "Microsoft Graph user authentication methods", [
        "Registered methods do not prove Conditional Access enforcement or MFA success.",
        "Only method type and ID are returned; phone numbers, secrets and key material are excluded.",
        "Reading other users requires UserAuthenticationMethod.Read.All and a supported Entra role.",
    ]), "user_id": user_id, "methods": methods, "count": len(methods)}


def list_applications(subscription_id: str, service_principals: bool = False) -> dict:
    _scope(subscription_id)
    if service_principals:
        path = "servicePrincipals"
        select = "id,appId,displayName,accountEnabled,servicePrincipalType,appOwnerOrganizationId,passwordCredentials,keyCredentials"
    else:
        path = "applications"
        select = "id,appId,displayName,signInAudience,createdDateTime,passwordCredentials,keyCredentials"
    source = _graph_rows(path, {"$select": select, "$top": "999"})
    safe_rows = []
    for row in source:
        credentials = []
        for kind in ("passwordCredentials", "keyCredentials"):
            for credential in row.get(kind, []):
                credentials.append({"type": kind, "key_id": credential.get("keyId"), "display_name": credential.get("displayName"),
                                    "start": credential.get("startDateTime"), "end": credential.get("endDateTime")})
        safe = {key: value for key, value in row.items() if key not in {"passwordCredentials", "keyCredentials"}}
        safe["credential_metadata"] = credentials
        safe_rows.append(safe)
    return {**_metadata(subscription_id, f"Microsoft Graph /{path}", ["Credential secrets, certificates, and private key material are not returned."]),
            "objects": safe_rows, "count": len(safe_rows)}


def get_user_access_mapping(subscription_id: str, user_id: str) -> dict:
    import re
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", user_id):
        raise ValueError("A valid Entra user object ID is required.")
    user = _graph_object(f"users/{user_id}?$select=id,displayName,userPrincipalName,userType")
    groups = get_user_groups(subscription_id, user_id).get("groups", [])
    assignments = list_azure_role_assignments(subscription_id).get("role_assignments", [])
    principal_ids = {user_id.casefold(), *(str(group.get("id", "")).casefold() for group in groups)}
    applied = [row for row in assignments if str(row.get("principal_id", "")).casefold() in principal_ids]
    client = ResourceManagementClient(get_credential(), subscription_id, transport=get_azure_transport())
    visible_resources = []
    for resource in client.resources.list():
        if not resource.id:
            continue
        resource_id = str(resource.id)
        resource_lower = resource_id.casefold().rstrip("/")
        for assignment in applied:
            scope = str(assignment.get("scope", "")).casefold().rstrip("/")
            if scope and (resource_lower == scope or resource_lower.startswith(scope + "/")):
                principal_id = str(assignment.get("principal_id", ""))
                visible_resources.append({
                    "resource_id": resource_id, "name": resource.name, "type": resource.type,
                    "resource_group": resource_id.split("/resourceGroups/")[-1].split("/")[0] if "/resourceGroups/" in resource_id else None,
                    "location": resource.location, "role_name": assignment.get("role_name"),
                    "assignment_scope": assignment.get("scope"),
                    "assignment_kind": "Direct user assignment" if principal_id.casefold() == user_id.casefold() else "Transitive group assignment",
                    "principal_id": principal_id,
                })
    return {**_metadata(subscription_id, "Microsoft Graph user/transitive groups and Azure RBAC assignments",
                        ["This is partial control-plane evidence only. It does not resolve management-group assignments, deny assignments, PIM eligibility, Azure Lighthouse, data-plane roles, or service-specific authorization."]),
            "user": {key: user.get(key) for key in ("id", "displayName", "userPrincipalName", "userType")},
            "groups": groups, "role_assignments": applied, "resources": visible_resources,
            "resource_count": len(visible_resources), "complete_effective_access": False}


def list_directory_roles(subscription_id: str) -> dict:
    _scope(subscription_id)
    assignments = _graph_rows("roleManagement/directory/roleAssignments", {"$select": "id,principalId,roleDefinitionId,directoryScopeId,appScopeId", "$top": "999"})
    definitions = _graph_rows("roleManagement/directory/roleDefinitions", {"$select": "id,displayName,description,isBuiltIn", "$top": "999"})
    role_names = {str(row.get("id")): row.get("displayName") for row in definitions}
    rows = [{**row, "role_name": role_names.get(str(row.get("roleDefinitionId")), row.get("roleDefinitionId"))} for row in assignments]
    return {**_metadata(subscription_id, "Microsoft Graph Entra directory role assignments", ["Entra directory roles are distinct from Azure RBAC; transitive group membership and full effective access are not resolved here."]), "role_assignments": rows, "count": len(rows)}


def list_pim_schedules(subscription_id: str) -> dict:
    _scope(subscription_id)
    results: dict[str, list] = {}
    failures: list[str] = []
    for name, path in (("active", "roleManagement/directory/roleAssignmentSchedules"), ("eligible", "roleManagement/directory/roleEligibilitySchedules")):
        try:
            results[name] = _graph_rows(path, {"$select": "id,principalId,roleDefinitionId,directoryScopeId,status,assignmentType,startDateTime,endDateTime", "$top": "999"}, limit=1000)
        except IdentityAccessError as exc:
            failures.append(f"{name}: {exc}")
            results[name] = []
    return {**_metadata(subscription_id, "Microsoft Graph PIM schedule endpoints", ["Graph PIM schedules are tenant-wide and may require RoleAssignmentSchedule.Read.Directory / RoleEligibilitySchedule.Read.Directory and PIM licensing."]), **results,
            "failures": failures, "complete": not failures}


def collect_iam_chat_evidence(question: str) -> dict:
    """Collect a bounded, read-only evidence bundle for an IAM chat question."""
    import re
    subscription_id = get_current_subscription_id()
    query = question.casefold()
    email_match = re.search(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", question)
    evidence: dict = {"subscription_id": subscription_id, "read_only": True, "collected_at": datetime.now(IST).isoformat(), "limitations": []}

    if any(term in query for term in ("sign-in", "signin", "login", "failed sign")):
        evidence["sign_in_logs"] = list_sign_ins(subscription_id, days=7, limit=50)
    elif any(term in query for term in ("audit", "who changed", "who modified", "who granted", "granted role", "role assignment change")):
        evidence["directory_audit_logs"] = list_directory_audits(subscription_id, days=7, limit=50)
        if any(term in query for term in ("azure role", "rbac", "subscription", "who granted")):
            try:
                from backend.tools.azure_monitor_tools import get_activity_logs
                evidence["azure_activity_logs"] = get_activity_logs(subscription_id, hours=168, search="role assignment")
            except Exception as exc:
                evidence["azure_activity_logs_unavailable"] = f"Azure Activity Log read failed ({type(exc).__name__}); verify Monitor Reader access and retention."
    elif any(term in query for term in ("conditional access", "mfa", "multifactor", "authentication method")):
        evidence["conditional_access"] = list_conditional_access(subscription_id)
        if email_match:
            matches = list_entra_users(subscription_id, search=email_match.group(0), limit=10).get("users", [])
            evidence["matched_users"] = matches
            if matches:
                try:
                    evidence["authentication_methods"] = list_user_authentication_methods(subscription_id, str(matches[0].get("id")))
                except IdentityAccessError as exc:
                    evidence["authentication_methods_unavailable"] = str(exc)
    elif any(term in query for term in ("group", "membership", "member of")):
        if email_match:
            matches = list_entra_users(subscription_id, search=email_match.group(0), limit=10).get("users", [])
            evidence["matched_users"] = matches
            if matches:
                evidence["user_groups"] = get_user_groups(subscription_id, str(matches[0].get("id")))
        else:
            evidence["groups"] = list_entra_groups(subscription_id, limit=100)
    elif any(term in query for term in ("service principal", "managed identity", "app registration")):
        evidence["applications"] = list_applications(subscription_id, service_principals="service principal" in query or "managed identity" in query)
    elif email_match:
        matches = list_entra_users(subscription_id, search=email_match.group(0), limit=10).get("users", [])
        evidence["matched_users"] = matches
        if matches:
            evidence["user_access"] = get_user_access_mapping(subscription_id, str(matches[0].get("id")))
    else:
        assignments = list_azure_role_assignments(subscription_id)
        users = list_entra_users(subscription_id, limit=1000)
        users_by_id = {str(row.get("id", "")).casefold(): row for row in users.get("users", [])}
        evidence["azure_rbac"] = assignments
        evidence["entra_users"] = users
        evidence["role_principals"] = [{**row, "principal_display_name": (users_by_id.get(str(row.get("principal_id", "")).casefold()) or {}).get("displayName"),
                                         "principal_upn": (users_by_id.get(str(row.get("principal_id", "")).casefold()) or {}).get("userPrincipalName")}
                                        for row in assignments.get("role_assignments", [])[:100]]

    evidence["scope_note"] = "Graph evidence is from the signed-in tenant; Azure evidence is for the active CLI subscription only. This bundle does not establish complete effective access."
    return evidence
