from __future__ import annotations

import re
import json
from io import BytesIO
from zipfile import ZIP_DEFLATED, ZipFile

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field
from starlette.responses import Response

from backend.reporting import build_xlsx, build_security_xlsx, build_security_csv_zip, build_security_pdf
from backend.tools.defender_cloud_tools import collect_security_intelligence

router = APIRouter()


class XlsxReportRequest(BaseModel):
    report_name: str = Field(min_length=1, max_length=120)
    metadata: dict[str, str | int | float | bool | None] = Field(default_factory=dict)
    rows: list[dict[str, object]] = Field(max_length=20000)


@router.post("/reports/xlsx")
def export_xlsx(request: XlsxReportRequest):
    if len(request.metadata) > 100 or any(len(str(key)) > 120 for key in request.metadata):
        raise HTTPException(status_code=400, detail="Report metadata exceeds the supported limits.")
    if any(len(row) > 200 for row in request.rows):
        raise HTTPException(status_code=400, detail="A report row exceeds the 200-column limit.")
    safe_name = re.sub(r"[^A-Za-z0-9_-]+", "-", request.report_name).strip("-_") or "report"
    try:
        content = build_xlsx(request.report_name, request.metadata, request.rows)
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Could not create the Excel report from the supplied evidence.") from exc
    return Response(content, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", headers={
        "Content-Disposition": f'attachment; filename="techops-{safe_name}.xlsx"',
        "Cache-Control": "no-store",
    })


@router.get("/reports/defender")
def export_defender_report(
    format: str = Query(default="all", pattern="^(xlsx|csv|pdf|all)$"),
    subscription_id: str | None = Query(default=None, min_length=1),
):
    """Collect a fresh read-only Defender snapshot and export all underlying records."""
    try:
        snapshot = collect_security_intelligence(subscription_id)
        metadata = {
            "report": "Microsoft Defender for Cloud Security Assessment",
            "collection_time_utc": snapshot.get("collected_at_utc"),
            "subscription_count": snapshot.get("subscription_count", 0),
            "scope": subscription_id or "All accessible subscriptions",
            "read_only": True,
        }
        if format == "xlsx":
            content = build_security_xlsx("Defender Security Assessment", metadata, snapshot.get("sources", {}), snapshot.get("source_status", {}), snapshot.get("failures", []), snapshot.get("limitations", []))
            media_type, filename = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "defender-security-assessment.xlsx"
        elif format == "csv":
            content = build_security_csv_zip(snapshot)
            media_type, filename = "application/zip", "defender-security-assessment-csv.zip"
        elif format == "pdf":
            content = build_security_pdf(snapshot)
            media_type, filename = "application/pdf", "defender-security-assessment.pdf"
        else:
            content = BytesIO()
            with ZipFile(content, "w", ZIP_DEFLATED) as archive:
                archive.writestr("defender-security-assessment.xlsx", build_security_xlsx("Defender Security Assessment", metadata, snapshot.get("sources", {}), snapshot.get("source_status", {}), snapshot.get("failures", []), snapshot.get("limitations", [])))
                archive.writestr("defender-security-assessment-csv.zip", build_security_csv_zip(snapshot))
                archive.writestr("defender-security-assessment.pdf", build_security_pdf(snapshot))
                archive.writestr("snapshot-manifest.json", json.dumps({"metadata": metadata, "source_status": snapshot.get("source_status", {}), "record_counts": {key: len(value) for key, value in snapshot.get("sources", {}).items()}, "failures": snapshot.get("failures", []), "limitations": snapshot.get("limitations", [])}, ensure_ascii=False, indent=2, default=str))
            content = content.getvalue()
            media_type, filename = "application/zip", "defender-security-assessment-all-formats.zip"
        return Response(content, media_type=media_type, headers={"Content-Disposition": f'attachment; filename="{filename}"', "Cache-Control": "no-store"})
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail="Could not collect or export current Defender evidence. Check Azure sign-in, source permissions, and backend logs.") from exc
