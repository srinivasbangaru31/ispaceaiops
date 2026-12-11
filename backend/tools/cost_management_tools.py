from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from urllib.parse import urlparse
from uuid import UUID
import time

import httpx

from backend.azure_tools import get_credential

ARM = "https://management.azure.com"
API_VERSION = "2023-11-01"


class CostManagementThrottled(RuntimeError):
    pass


def query_actual_cost(subscription_id: str, date_from: str | None = None, date_to: str | None = None,
                      comparison_from: str | None = None, comparison_to: str | None = None) -> dict:
    try:
        UUID(subscription_id)
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("A valid Azure subscription ID is required.") from exc
    end = date.fromisoformat(date_to) if date_to else date.today() - timedelta(days=1)
    start = date.fromisoformat(date_from) if date_from else end - timedelta(days=29)
    if start > end:
        raise ValueError("The start date must be on or before the end date.")
    if (end - start).days > 365:
        raise ValueError("Cost queries are limited to a 366-day reporting period.")
    if bool(comparison_from) != bool(comparison_to):
        raise ValueError("Both comparison dates must be supplied together.")
    compare_start = date.fromisoformat(comparison_from) if comparison_from else None
    compare_end = date.fromisoformat(comparison_to) if comparison_to else None
    if compare_start and compare_end and compare_start > compare_end:
        raise ValueError("The comparison start date must be on or before its end date.")
    query_start = min(start, compare_start) if compare_start else start
    query_end = max(end, compare_end) if compare_end else end
    if (query_end - query_start).days > 365:
        raise ValueError("The selected and comparison periods together are limited to 366 days.")
    scope = f"/subscriptions/{subscription_id}"
    token = get_credential().get_token("https://management.azure.com/.default").token
    payload = {
        "type": "ActualCost",
        "timeframe": "Custom",
        "timePeriod": {"from": query_start.isoformat(), "to": query_end.isoformat()},
        "dataset": {
            "granularity": "Daily",
            "aggregation": {"totalCost": {"name": "PreTaxCost", "function": "Sum"}},
            "grouping": [
                {"type": "Dimension", "name": "ResourceId"},
                {"type": "Dimension", "name": "ServiceName"},
            ],
        },
    }
    url = f"{ARM}{scope}/providers/Microsoft.CostManagement/query?api-version={API_VERSION}"
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    columns: list[str] = []
    rows: list[dict] = []
    page_count = 0
    while url and page_count < 20:
        parsed = urlparse(url)
        if parsed.scheme != "https" or parsed.hostname != "management.azure.com":
            raise RuntimeError("Azure returned an invalid Cost Management continuation URL.")
        # ARM is directly reachable in this local setup; the inherited proxy
        # points at a dead 127.0.0.1:9 endpoint. Do not apply this override to
        # AI or other non-Azure outbound requests.
        for attempt in range(3):
            response = httpx.post(url, headers=headers, json=payload, timeout=60, trust_env=False)
            if response.status_code != 429:
                break
            retry_after = response.headers.get("Retry-After", "2")
            try:
                wait_seconds = min(15, max(1, int(float(retry_after))))
            except (ValueError, TypeError):
                wait_seconds = 2
            if attempt == 2:
                raise CostManagementThrottled(f"Azure Cost Management is throttling requests. Retry in about {wait_seconds} seconds.")
            time.sleep(wait_seconds)
        if response.is_error:
            detail = response.text[:500]
            if response.status_code == 403:
                raise PermissionError("Cost Management access is denied. Grant Cost Management Reader at this subscription or a supported billing scope.")
            raise RuntimeError(f"Azure Cost Management query failed (HTTP {response.status_code}): {detail}")
        page = {} if response.status_code == 204 else response.json()
        properties = page.get("properties") or page
        if not columns:
            columns = [column.get("name") for column in properties.get("columns", [])]
        rows.extend(dict(zip(columns, row)) for row in properties.get("rows", []))
        url = properties.get("nextLink")
        page_count += 1
    cost_key = next((key for key in columns if key and key.casefold() in {"pretaxcost", "cost"}), None)
    currency_key = next((key for key in columns if key and key.casefold() == "currency"), None)
    date_key = next((key for key in columns if key and key.casefold() in {"usagedate", "date"}), None)
    resource_key = next((key for key in columns if key and key.casefold() == "resourceid"), None)
    service_key = next((key for key in columns if key and key.casefold() == "servicename"), None)
    if not cost_key and rows:
        raise RuntimeError("Azure returned a cost response without a recognized cost column; no totals were calculated.")
    cost_key = cost_key or "PreTaxCost"
    totals: dict[str, float] = {}
    comparison_totals: dict[str, float] = {}
    by_day: dict[str, dict[str, float]] = {}
    current_rows = []
    comparison_rows = []
    for row in rows:
        try:
            amount = float(row[cost_key] or 0)
        except (ValueError, TypeError):
            continue
        currency = str(row.get(currency_key) or "Currency unavailable")
        day_value = row.get(date_key)
        day = str(day_value) if day_value is not None else ""
        if day.isdigit() and len(day) == 8:
            day = f"{day[:4]}-{day[4:6]}-{day[6:8]}"
        row_date = None
        try:
            row_date = date.fromisoformat(day)
        except ValueError:
            pass
        if row_date and start <= row_date <= end:
            totals[currency] = totals.get(currency, 0.0) + amount
            current_rows.append(row)
        elif compare_start and compare_end and row_date and compare_start <= row_date <= compare_end:
            comparison_totals[currency] = comparison_totals.get(currency, 0.0) + amount
            comparison_rows.append(row)
        elif not compare_start and (row_date is None or start <= row_date <= end):
            totals[currency] = totals.get(currency, 0.0) + amount
            current_rows.append(row)
        if day_value is not None:
            by_day.setdefault(day, {})[currency] = by_day.setdefault(day, {}).get(currency, 0.0) + amount
    current_rows.sort(key=lambda row: float(row.get(cost_key) or 0), reverse=True)
    return {
        "data_source": "Azure Cost Management Query API (ActualCost / PreTaxCost)",
        "subscription_id": subscription_id,
        "collected_at_utc": datetime.now(timezone.utc).isoformat(),
        "period": {"from": start.isoformat(), "to": end.isoformat()},
        "comparison_period": ({"from": compare_start.isoformat(), "to": compare_end.isoformat()} if compare_start and compare_end else None),
        "billing_latency_note": "Actual cost can be delayed and can change as Azure finalizes usage, credits, refunds, and adjustments.",
        "totals_by_currency": totals,
        "comparison_totals_by_currency": comparison_totals,
        "daily_by_currency": [{"date": day, "totals_by_currency": values} for day, values in sorted(by_day.items())],
        "top_resources": [
            {"resource_id": row.get(resource_key), "service": row.get(service_key),
             "cost": row.get(cost_key), "currency": row.get(currency_key),
             "usage_date": (f"{str(row.get(date_key))[:4]}-{str(row.get(date_key))[4:6]}-{str(row.get(date_key))[6:8]}"
                           if str(row.get(date_key) or "").isdigit() and len(str(row.get(date_key))) == 8
                           else row.get(date_key))}
            for row in current_rows[:100]
        ],
        "row_count": len(current_rows),
        "comparison_row_count": len(comparison_rows),
        "partial": bool(url),
        "currency_handling": "Amounts remain separated by Azure-returned currency; different currencies are never added together.",
        "estimate": False,
    }
