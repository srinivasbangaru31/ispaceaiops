import logging

from fastapi import APIRouter, HTTPException, Query
from azure.core.exceptions import ClientAuthenticationError

from backend.azure_tools import (
    list_subscriptions,
    list_resource_groups,
    list_virtual_machines,
    list_network_resources,
    get_current_subscription_id,
    list_security_assessments,
    list_backup_inventory,
    list_app_service_backups,
    list_storage_accounts,
)
from backend.tools.cost_management_tools import CostManagementThrottled, query_actual_cost
from backend.tools.storage_configuration_tools import assess_storage_configuration
from backend.tools.defender_cloud_tools import collect_security_intelligence
from backend.tools.identity_access_tools import (
    IdentityAccessError,
    get_user_access_mapping,
    get_user_groups,
    list_applications,
    list_azure_role_assignments,
    list_conditional_access,
    list_directory_audits,
    list_directory_roles,
    list_entra_groups,
    list_entra_users,
    list_group_members,
    list_pim_schedules,
    list_sign_ins,
    list_user_authentication_methods,
)

router = APIRouter()
logger = logging.getLogger(__name__)


def _identity_read(call, *args, **kwargs):
    try:
        return call(*args, **kwargs)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except IdentityAccessError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("IAM read failed")
        raise HTTPException(status_code=502, detail="Unable to retrieve IAM evidence. Check Graph consent, Azure read access, and backend logs.") from exc


def _iam_subscription(subscription_id: str | None) -> str:
    return subscription_id or get_current_subscription_id()


@router.get("/iam/overview")
def get_iam_overview(subscription_id: str | None = Query(default=None, min_length=1)):
    sid = _iam_subscription(subscription_id)
    results = {}
    failures = []
    for key, call, args, kwargs in (
        ("users", list_entra_users, (sid,), {"limit": 1000}),
        ("azure_rbac", list_azure_role_assignments, (sid,), {}),
        ("directory_roles", list_directory_roles, (sid,), {}),
    ):
        try:
            results[key] = call(*args, **kwargs)
        except IdentityAccessError as exc:
            failures.append({"source": key, "status_code": exc.status_code, "error": str(exc)})
    sources = [value.get("source") for value in results.values() if value.get("source")]
    limitations = [limitation for value in results.values() for limitation in value.get("limitations", [])]
    return {"subscription": {"id": sid, "name": next((value.get("subscription_name") for value in results.values() if value.get("subscription_name")), None),
                             "tenant_id": next((value.get("tenant_id") for value in results.values() if value.get("tenant_id")), None)},
            "counts": {"users": results.get("users", {}).get("total"),
                       "azure_rbac_assignments": results.get("azure_rbac", {}).get("count"),
                       "entra_directory_role_assignments": results.get("directory_roles", {}).get("count")},
            "sources": sources, "source_results": {key: {"count": value.get("count", value.get("total")), "status": "available"} for key, value in results.items()},
            "failures": failures, "collected_at": next((value.get("collected_at") for value in results.values() if value.get("collected_at")), None),
            "read_only": True, "limitations": limitations}


@router.get("/iam/users")
def get_iam_users(subscription_id: str | None = Query(default=None, min_length=1), search: str = Query(default="", max_length=200), limit: int = Query(default=100, ge=1, le=1000), offset: int = Query(default=0, ge=0, le=5000)):
    return _identity_read(list_entra_users, _iam_subscription(subscription_id), search, limit, offset)


@router.get("/iam/groups")
def get_iam_groups(subscription_id: str | None = Query(default=None, min_length=1), search: str = Query(default="", max_length=200)):
    return _identity_read(list_entra_groups, _iam_subscription(subscription_id), search)


@router.get("/iam/groups/{group_id}/members")
def get_iam_group_members(group_id: str, subscription_id: str | None = Query(default=None, min_length=1), limit: int = Query(default=500, ge=1, le=1000)):
    return _identity_read(list_group_members, _iam_subscription(subscription_id), group_id, limit)


@router.get("/iam/users/{user_id}/groups")
def get_iam_user_groups(user_id: str, subscription_id: str | None = Query(default=None, min_length=1)):
    return _identity_read(get_user_groups, _iam_subscription(subscription_id), user_id)


@router.get("/iam/rbac")
def get_iam_rbac(subscription_id: str | None = Query(default=None, min_length=1)):
    return _identity_read(list_azure_role_assignments, _iam_subscription(subscription_id))


@router.get("/iam/directory-roles")
def get_iam_directory_roles(subscription_id: str | None = Query(default=None, min_length=1)):
    return _identity_read(list_directory_roles, _iam_subscription(subscription_id))


@router.get("/iam/users/{user_id}/access")
def get_iam_user_access(user_id: str, subscription_id: str | None = Query(default=None, min_length=1)):
    return _identity_read(get_user_access_mapping, _iam_subscription(subscription_id), user_id)


@router.get("/iam/pim")
def get_iam_pim(subscription_id: str | None = Query(default=None, min_length=1)):
    return _identity_read(list_pim_schedules, _iam_subscription(subscription_id))


@router.get("/iam/applications")
def get_iam_applications(subscription_id: str | None = Query(default=None, min_length=1)):
    return _identity_read(list_applications, _iam_subscription(subscription_id), False)


@router.get("/iam/service-principals")
def get_iam_service_principals(subscription_id: str | None = Query(default=None, min_length=1)):
    return _identity_read(list_applications, _iam_subscription(subscription_id), True)


@router.get("/iam/conditional-access")
def get_iam_conditional_access(subscription_id: str | None = Query(default=None, min_length=1)):
    return _identity_read(list_conditional_access, _iam_subscription(subscription_id))


@router.get("/iam/users/{user_id}/authentication-methods")
def get_iam_user_authentication_methods(user_id: str, subscription_id: str | None = Query(default=None, min_length=1)):
    return _identity_read(list_user_authentication_methods, _iam_subscription(subscription_id), user_id)


@router.get("/iam/sign-ins")
def get_iam_sign_ins(subscription_id: str | None = Query(default=None, min_length=1), days: int = Query(default=7, ge=1, le=30), limit: int = Query(default=100, ge=1, le=500)):
    return _identity_read(list_sign_ins, _iam_subscription(subscription_id), days, limit)


@router.get("/iam/audit-logs")
def get_iam_audit_logs(subscription_id: str | None = Query(default=None, min_length=1), days: int = Query(default=7, ge=1, le=30), limit: int = Query(default=100, ge=1, le=500)):
    return _identity_read(list_directory_audits, _iam_subscription(subscription_id), days, limit)


@router.get("/subscriptions")
def get_subscriptions():
    try:
        return {"subscriptions": list_subscriptions()}
    except RuntimeError as exc:
        logger.exception("Azure subscription profile is not ready")
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception:
        logger.exception("Azure subscription inventory failed")
        raise HTTPException(
            status_code=502,
        detail="Unable to retrieve Azure subscriptions. Check the backend log and project-local Azure CLI sign-in."
        )


@router.get("/resource-groups")
def get_resource_groups(
    subscription_id: str | None = Query(default=None, min_length=1)
):
    try:
        subscription_id = subscription_id or get_current_subscription_id()
        return {
            "resource_groups": list_resource_groups(subscription_id)
        }
    except ClientAuthenticationError as exc:
        logger.exception("Azure CLI authentication failed while listing resource groups")
        raise HTTPException(
            status_code=503,
            detail="Azure CLI could not obtain a token from the project-local profile. From the project root run `scripts/azure-login.ps1` for browser sign-in, then retry. Check Conditional Access if Microsoft Entra ID still blocks the token.",
        ) from exc
    except Exception:
        logger.exception("Azure resource group inventory failed")
        raise HTTPException(
            status_code=502,
            detail="Unable to retrieve Azure resource groups."
        )


@router.get("/virtual-machines")
def get_virtual_machines(
    subscription_id: str | None = Query(default=None, min_length=1)
):
    try:
        subscription_id = subscription_id or get_current_subscription_id()
        return {
            "virtual_machines": list_virtual_machines(subscription_id)
        }
    except ClientAuthenticationError as exc:
        logger.exception("Azure CLI authentication failed while listing virtual machines")
        raise HTTPException(
            status_code=503,
            detail="Azure CLI could not obtain a token from the project-local profile. From the project root run `scripts/azure-login.ps1` for browser sign-in, then retry. Check Conditional Access if Microsoft Entra ID still blocks the token.",
        ) from exc
    except Exception:
        logger.exception("Azure VM inventory failed")
        raise HTTPException(
            status_code=502,
            detail="Unable to retrieve Azure virtual machines."
        )


@router.get("/networking")
def get_networking_resources(
    subscription_id: str | None = Query(default=None, min_length=1)
):
    try:
        subscription_id = subscription_id or get_current_subscription_id()
        return list_network_resources(subscription_id)
    except ClientAuthenticationError as exc:
        logger.exception("Azure CLI authentication failed while listing network resources")
        raise HTTPException(
            status_code=503,
            detail="Azure CLI could not obtain a token from the project-local profile. From the project root run `scripts/azure-login.ps1` for browser sign-in, then retry. Check Conditional Access if Microsoft Entra ID still blocks the token.",
        ) from exc
    except RuntimeError as exc:
        logger.exception("Azure CLI profile could not load inventory")
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception:
        logger.exception("Azure network inventory failed")
        raise HTTPException(status_code=502, detail="Unable to retrieve Azure network resources.")


@router.get("/inventory")
def get_azure_inventory(
    subscription_id: str | None = Query(default=None, min_length=1)
):
    try:
        subscriptions = list_subscriptions()
        resolved_subscription_id = subscription_id or get_current_subscription_id()
        return {
            "subscriptions": subscriptions,
            "active_subscription_id": resolved_subscription_id,
            "resource_groups": list_resource_groups(resolved_subscription_id),
            "virtual_machines": list_virtual_machines(resolved_subscription_id),
            **list_network_resources(resolved_subscription_id),
        }
    except ClientAuthenticationError as exc:
        logger.exception("Azure CLI authentication failed while loading inventory")
        raise HTTPException(
            status_code=503,
            detail="Azure CLI could not obtain a token from the project-local profile. From the project root run `scripts/azure-login.ps1` for browser sign-in, then retry. Check Conditional Access if Microsoft Entra ID still blocks the token.",
        ) from exc
    except RuntimeError as exc:
        logger.exception("Azure CLI profile could not load inventory")
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    except Exception:
        logger.exception("Azure inventory load failed")
        raise HTTPException(status_code=502, detail="Unable to load Azure inventory. Check Azure Reader permissions.")


@router.get("/security/intelligence")
def get_security_intelligence(subscription_id: str | None = Query(default=None, min_length=1)):
    try:
        return collect_security_intelligence(subscription_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Defender for Cloud intelligence collection failed")
        raise HTTPException(status_code=502, detail="Unable to collect Defender for Cloud data. Check Azure Reader/Security Reader access and backend logs.") from exc

@router.get("/security/assessments")
def get_security_assessments(subscription_id: str = Query(min_length=1)):
    try:
        return list_security_assessments(subscription_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception:
        logger.exception("Defender for Cloud assessment query failed")
        raise HTTPException(status_code=502, detail="Unable to retrieve Defender for Cloud assessments. Check Defender for Cloud availability and Security Reader permissions.")


@router.get("/backups")
def get_backup_inventory(subscription_id: str = Query(min_length=1)):
    try:
        return list_backup_inventory(subscription_id)
    except Exception:
        logger.exception("Azure backup inventory query failed")
        raise HTTPException(status_code=502, detail="Unable to retrieve Azure backup inventory. Check Recovery Services Reader permissions.")


@router.get("/app-backups")
def get_app_backup_history(
    subscription_id: str = Query(min_length=1),
    resource_id: str = Query(min_length=1),
):
    try:
        return list_app_service_backups(subscription_id, resource_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception:
        logger.exception("App Service backup history query failed")
        raise HTTPException(status_code=502, detail="Unable to retrieve app backup history. Check App Service read permissions and whether backups are configured.")


@router.get("/cost/actual")
def get_actual_cost(
    subscription_id: str = Query(min_length=1),
    date_from: str | None = Query(default=None),
    date_to: str | None = Query(default=None),
    comparison_from: str | None = Query(default=None),
    comparison_to: str | None = Query(default=None),
):
    try:
        return query_actual_cost(subscription_id, date_from, date_to, comparison_from, comparison_to)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except CostManagementThrottled as exc:
        raise HTTPException(status_code=429, detail=str(exc), headers={"Retry-After": "15"}) from exc
    except Exception as exc:
        logger.exception("Azure actual cost query failed")
        raise HTTPException(status_code=502, detail=str(exc)) from exc


@router.get("/storage/configuration")
def get_storage_configuration(subscription_id: str = Query(min_length=1)):
    try:
        accounts = list_storage_accounts(subscription_id)
        return assess_storage_configuration(subscription_id, accounts)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        logger.exception("Azure storage configuration assessment failed")
        raise HTTPException(status_code=502, detail=str(exc)) from exc
