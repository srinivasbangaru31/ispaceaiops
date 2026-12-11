import logging

from fastapi import APIRouter, HTTPException, Query

from backend.tools.azure_monitor_tools import (
    get_resource_metrics,
    get_activity_logs
)
from backend.agents.azure_rca_agent import analyze_vm_cpu

router = APIRouter()
logger = logging.getLogger(__name__)


@router.get("/rca/vm")
def read_vm_rca(
    subscription_id: str = Query(min_length=1),
    resource_id: str = Query(min_length=1),
    hours: int = Query(default=6, ge=1, le=24),
):
    """Build a read-only VM triage summary from metrics and recent activity."""
    try:
        metrics = get_resource_metrics(subscription_id, resource_id, "Percentage CPU", hours)
        activity = get_activity_logs(subscription_id, hours)
        matching_events = [
            event for event in activity["events"]
            if (event.get("resource_id") or "").lower() == resource_id.lower()
        ]
        return {
            "resource_id": resource_id,
            "period_hours": hours,
            "cpu_analysis": analyze_vm_cpu(metrics),
            "activity_events": matching_events,
            "evidence_sources": ["Azure Monitor CPU metrics", "Azure Activity Log"],
            "read_only": True,
            "note": "This is evidence-based triage, not a confirmed root cause. Review workload and guest OS metrics before remediation.",
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception:
        logger.exception("Azure VM RCA evidence query failed")
        raise HTTPException(status_code=502, detail="Unable to gather VM RCA evidence. Check Azure Monitor permissions, metric availability, and resource ID.")


@router.get("/metrics")
def read_metrics(
    subscription_id: str = Query(min_length=1),
    resource_id: str = Query(min_length=1),
    metric_name: str = "Percentage CPU",
    hours: int = Query(default=1, ge=1, le=24)
):
    try:
        return get_resource_metrics(
            subscription_id=subscription_id,
            resource_id=resource_id,
            metric_name=metric_name,
            hours=hours
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        logger.exception("Azure metrics query failed")
        raise HTTPException(
            status_code=502,
            detail="Unable to retrieve Azure metrics. Check permissions and metric availability."
        )


@router.get("/activity-logs")
def read_activity_logs(
    subscription_id: str = Query(min_length=1),
    hours: int = Query(default=24, ge=1, le=168),
    search: str | None = Query(default=None, max_length=200),
):
    try:
        return get_activity_logs(
            subscription_id=subscription_id,
            hours=hours,
            search=search,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except Exception:
        logger.exception("Azure Activity Logs query failed")
        raise HTTPException(
            status_code=502,
            detail="Unable to retrieve Azure Activity Logs. Check permissions."
        )
