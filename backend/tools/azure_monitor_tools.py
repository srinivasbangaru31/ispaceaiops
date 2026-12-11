from datetime import datetime, timedelta, timezone

from azure.mgmt.monitor import MonitorManagementClient
from backend.azure_tools import get_credential, get_azure_transport


def get_monitor_client(subscription_id: str):
    return MonitorManagementClient(
        credential=get_credential(),
        subscription_id=subscription_id,
        transport=get_azure_transport(),
    )


def validate_resource_id(resource_id: str, subscription_id: str):
    parts = resource_id.strip().split("/")
    if (len(parts) < 9 or parts[0] != "" or parts[1].lower() != "subscriptions"
            or parts[2].lower() != subscription_id.lower() or parts[3].lower() != "resourcegroups"
            or parts[5].lower() != "providers"):
        raise ValueError(
            "A valid Azure resource ID from the selected subscription is required."
        )


def get_resource_metrics(
    subscription_id: str,
    resource_id: str,
    metric_name: str = "Percentage CPU",
    hours: int = 1
):
    validate_resource_id(resource_id, subscription_id)

    if hours < 1 or hours > 24:
        raise ValueError("Hours must be between 1 and 24.")

    client = get_monitor_client(subscription_id)

    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(hours=hours)

    result = client.metrics.list(
        resource_uri=resource_id,
        timespan=(
            f"{start_time.isoformat()}/"
            f"{end_time.isoformat()}"
        ),
        interval="PT5M",
        metricnames=metric_name,
        aggregation="Average,Maximum"
    )

    output = []

    for metric in result.value:
        for series in metric.timeseries or []:
            for point in series.data or []:
                output.append({
                    "timestamp": (
                        point.time_stamp.isoformat()
                        if point.time_stamp else None
                    ),
                    "average": point.average,
                    "maximum": point.maximum,
                    "metric": metric.name.localized_value
                    if metric.name else metric.name
                })

    return {
        "resource_id": resource_id,
        "metric_name": metric_name,
        "period_hours": hours,
        "data_points": output
    }


def get_activity_logs(
    subscription_id: str,
    hours: int = 24,
    search: str | None = None,
):
    if hours < 1 or hours > 168:
        raise ValueError("Hours must be between 1 and 168.")

    client = get_monitor_client(subscription_id)

    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(hours=hours)

    filter_query = (
        f"eventTimestamp ge '{start_time.isoformat()}' "
        f"and eventTimestamp le '{end_time.isoformat()}'"
    )

    logs = client.activity_logs.list(
        filter=filter_query,
        select=(
            "eventTimestamp,operationName,status,"
            "resourceGroupName,resourceId,level,"
            "correlationId,description"
        )
    )

    output = []

    for log in logs:
        output.append({
            "timestamp": (
                log.event_timestamp.isoformat()
                if log.event_timestamp else None
            ),
            "operation": (
                log.operation_name.localized_value
                if log.operation_name else None
            ),
            "status": (
                log.status.localized_value
                if log.status else None
            ),
            "resource_group": log.resource_group_name,
            "resource_id": log.resource_id,
            "level": log.level,
            "correlation_id": log.correlation_id,
            "description": log.description
        })

    if search and search.strip():
        needle = search.strip().casefold()
        output = [event for event in output if needle in " ".join(str(value or "") for value in event.values()).casefold()]

    return {
        "data_source": "Azure Monitor Activity Log",
        "subscription_id": subscription_id,
        "period_hours": hours,
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_events": len(output),
        "search": search,
        "events": output
    }
