"""Dependency-free XLSX generation for evidence-backed local reports."""
from __future__ import annotations

from io import BytesIO
import csv
import json
import re
import textwrap
from xml.etree.ElementTree import Element, SubElement, tostring
from zipfile import ZIP_DEFLATED, ZipFile


_SENSITIVE_REPORT_KEYS = ("password", "secret", "token", "privatekey", "private_key", "connectionstring", "connection_string", "accesskey", "access_key", "authorization", "credential")


def _redact_report_value(value):
    if isinstance(value, dict):
        return {key: ("[REDACTED]" if any(marker in str(key).casefold() for marker in _SENSITIVE_REPORT_KEYS) else _redact_report_value(item)) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_report_value(item) for item in value]
    if isinstance(value, tuple):
        return [_redact_report_value(item) for item in value]
    return value


def _column_name(index: int) -> str:
    name = ""
    while index:
        index, remainder = divmod(index - 1, 26)
        name = chr(65 + remainder) + name
    return name


def _cell(parent: Element, ref: str, value: object) -> None:
    cell = SubElement(parent, "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}c", {"r": ref, "t": "inlineStr"})
    inline = SubElement(cell, "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}is")
    text = SubElement(inline, "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}t", {"{http://www.w3.org/XML/1998/namespace}space": "preserve"})
    if isinstance(value, (dict, list, tuple)):
        import json
        value = json.dumps(value, ensure_ascii=False, default=str)
    text.text = "" if value is None else str(value)


def _sheet(headers: list[str], rows: list[list[object]]) -> bytes:
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    root = Element(f"{{{ns}}}worksheet")
    sheet_data = SubElement(root, f"{{{ns}}}sheetData")
    for row_number, values in enumerate([headers, *rows], start=1):
        row = SubElement(sheet_data, f"{{{ns}}}row", {"r": str(row_number)})
        for col_number, value in enumerate(values, start=1):
            _cell(row, f"{_column_name(col_number)}{row_number}", value)
    return tostring(root, encoding="utf-8", xml_declaration=True)


def build_xlsx(report_name: str, metadata: dict, rows: list[dict]) -> bytes:
    """Return a valid XLSX with evidence rows and a provenance worksheet."""
    columns = list(dict.fromkeys(key for row in rows for key in row)) or ["No records"]
    values = [[row.get(column) for column in columns] for row in rows] or [["No records returned"]]
    meta_rows = [[key, value] for key, value in metadata.items()]
    meta_rows.insert(0, ["Report", report_name])

    workbook_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    rel_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    root = Element(f"{{{workbook_ns}}}workbook")
    sheets = SubElement(root, f"{{{workbook_ns}}}sheets")
    SubElement(sheets, f"{{{workbook_ns}}}sheet", {"name": "Evidence", "sheetId": "1", f"{{{rel_ns}}}id": "rId1"})
    SubElement(sheets, f"{{{workbook_ns}}}sheet", {"name": "Report Metadata", "sheetId": "2", f"{{{rel_ns}}}id": "rId2"})

    relationships = Element("{http://schemas.openxmlformats.org/package/2006/relationships}Relationships")
    for idx in (1, 2):
        SubElement(relationships, "{http://schemas.openxmlformats.org/package/2006/relationships}Relationship", {
            "Id": f"rId{idx}", "Type": f"{rel_ns}/worksheet", "Target": f"worksheets/sheet{idx}.xml"
        })

    content_types = Element("{http://schemas.openxmlformats.org/package/2006/content-types}Types")
    SubElement(content_types, "{http://schemas.openxmlformats.org/package/2006/content-types}Default", {"Extension": "rels", "ContentType": "application/vnd.openxmlformats-package.relationships+xml"})
    SubElement(content_types, "{http://schemas.openxmlformats.org/package/2006/content-types}Default", {"Extension": "xml", "ContentType": "application/xml"})
    SubElement(content_types, "{http://schemas.openxmlformats.org/package/2006/content-types}Override", {"PartName": "/xl/workbook.xml", "ContentType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"})
    for idx in (1, 2):
        SubElement(content_types, "{http://schemas.openxmlformats.org/package/2006/content-types}Override", {"PartName": f"/xl/worksheets/sheet{idx}.xml", "ContentType": "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"})

    package_rels = Element("{http://schemas.openxmlformats.org/package/2006/relationships}Relationships")
    SubElement(package_rels, "{http://schemas.openxmlformats.org/package/2006/relationships}Relationship", {"Id": "rId1", "Type": f"{rel_ns}/officeDocument", "Target": "xl/workbook.xml"})

    buffer = BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", tostring(content_types, encoding="utf-8", xml_declaration=True))
        archive.writestr("_rels/.rels", tostring(package_rels, encoding="utf-8", xml_declaration=True))
        archive.writestr("xl/workbook.xml", tostring(root, encoding="utf-8", xml_declaration=True))
        archive.writestr("xl/_rels/workbook.xml.rels", tostring(relationships, encoding="utf-8", xml_declaration=True))
        archive.writestr("xl/worksheets/sheet1.xml", _sheet(columns, values))
        archive.writestr("xl/worksheets/sheet2.xml", _sheet(["Property", "Value"], meta_rows))
    return buffer.getvalue()


def build_security_xlsx(report_name: str, metadata: dict, sources: dict[str, list[dict]], source_status: dict, failures: list, limitations: list) -> bytes:
    """Build a complete source-separated workbook from one Defender snapshot."""
    workbook_ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    rel_ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    safe_sources = [(str(name)[:31] or "Source", rows) for name, rows in sources.items()]
    tabs = [("Executive Summary", [{"source": name, "records": len(rows), "status": source_status.get(name, {})} for name, rows in safe_sources])]
    safe_sources = [(name, [_redact_report_value(row) for row in rows]) for name, rows in safe_sources]
    tabs += safe_sources
    tabs += [("Data Sources", [{"source": name, **(status if isinstance(status, dict) else {})} for name, status in source_status.items()]), ("Permission Gaps", failures), ("Limitations", [{"limitation": item} for item in limitations]), ("Report Metadata", [{"property": key, "value": value} for key, value in metadata.items()])]

    root = Element(f"{{{workbook_ns}}}workbook")
    sheets = SubElement(root, f"{{{workbook_ns}}}sheets")
    relationships = Element("{http://schemas.openxmlformats.org/package/2006/relationships}Relationships")
    content_types = Element("{http://schemas.openxmlformats.org/package/2006/content-types}Types")
    content_ns = "http://schemas.openxmlformats.org/package/2006/content-types"
    SubElement(content_types, f"{{{content_ns}}}Default", {"Extension": "rels", "ContentType": "application/vnd.openxmlformats-package.relationships+xml"})
    SubElement(content_types, f"{{{content_ns}}}Default", {"Extension": "xml", "ContentType": "application/xml"})
    SubElement(content_types, f"{{{content_ns}}}Override", {"PartName": "/xl/workbook.xml", "ContentType": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"})
    for index, (name, rows) in enumerate(tabs, 1):
        # Excel sheet names cannot contain these characters and must be unique.
        clean = re.sub(r"[\\/*?:\[\]]", "_", name)[:31] or f"Sheet{index}"
        existing = {sheet.attrib["name"] for sheet in sheets}
        if clean in existing:
            clean = f"{clean[:26]}_{index}"
        SubElement(sheets, f"{{{workbook_ns}}}sheet", {"name": clean, "sheetId": str(index), f"{{{rel_ns}}}id": f"rId{index}"})
        SubElement(relationships, "{http://schemas.openxmlformats.org/package/2006/relationships}Relationship", {"Id": f"rId{index}", "Type": f"{rel_ns}/worksheet", "Target": f"worksheets/sheet{index}.xml"})
        SubElement(content_types, f"{{{content_ns}}}Override", {"PartName": f"/xl/worksheets/sheet{index}.xml", "ContentType": "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"})

    package_rels = Element("{http://schemas.openxmlformats.org/package/2006/relationships}Relationships")
    SubElement(package_rels, "{http://schemas.openxmlformats.org/package/2006/relationships}Relationship", {"Id": "rId1", "Type": f"{rel_ns}/officeDocument", "Target": "xl/workbook.xml"})
    buffer = BytesIO()
    with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", tostring(content_types, encoding="utf-8", xml_declaration=True))
        archive.writestr("_rels/.rels", tostring(package_rels, encoding="utf-8", xml_declaration=True))
        archive.writestr("xl/workbook.xml", tostring(root, encoding="utf-8", xml_declaration=True))
        archive.writestr("xl/_rels/workbook.xml.rels", tostring(relationships, encoding="utf-8", xml_declaration=True))
        for index, (name, rows) in enumerate(tabs, 1):
            if not isinstance(rows, list):
                rows = [{"value": rows}]
            archive.writestr(f"xl/worksheets/sheet{index}.xml", _sheet_for_records(rows))
    return buffer.getvalue()


def _sheet_for_records(rows: list[dict]) -> bytes:
    columns = list(dict.fromkeys(key for row in rows if isinstance(row, dict) for key in row)) or ["No records"]
    values = [[row.get(column) for column in columns] for row in rows if isinstance(row, dict)] or [["No records returned"]]
    return _sheet(columns, values)


def build_security_csv_zip(snapshot: dict) -> bytes:
    """Package every source dataset and a provenance manifest, with formula safety."""
    buffer = BytesIO()
    sources = {name: [_redact_report_value(row) for row in rows] for name, rows in snapshot.get("sources", {}).items()}
    manifest = {
        "report": "Microsoft Defender for Cloud security snapshot",
        "collection_time_utc": snapshot.get("collected_at_utc"),
        "subscription_count": snapshot.get("subscription_count"),
        "source_status": snapshot.get("source_status", {}),
        "record_counts": {name: len(rows) for name, rows in sources.items()},
        "failures": snapshot.get("failures", []),
        "limitations": snapshot.get("limitations", []),
        "read_only": True,
    }
    with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
        archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2, default=str))
        for name, rows in sources.items():
            # utf-8-sig makes files open cleanly in Excel while preserving UTF-8.
            import io
            stream = io.StringIO(newline="")
            columns = list(dict.fromkeys(key for row in rows if isinstance(row, dict) for key in row)) or ["No records"]
            writer = csv.DictWriter(stream, fieldnames=columns, extrasaction="ignore", lineterminator="\r\n")
            writer.writeheader()
            for row in rows:
                safe = {}
                for key in columns:
                    value = row.get(key, "")
                    numeric = isinstance(value, (int, float)) and not isinstance(value, bool)
                    if isinstance(value, (dict, list, tuple)):
                        value = json.dumps(value, ensure_ascii=False, default=str)
                    value = "" if value is None else str(value)
                    if not numeric and value.lstrip().startswith(("=", "+", "-", "@", "\t", "\r")):
                        value = "'" + value
                    safe[key] = value
                writer.writerow(safe)
            archive.writestr(f"{name}.csv", b"\xef\xbb\xbf" + stream.getvalue().encode("utf-8"))
    return buffer.getvalue()


def build_security_pdf(snapshot: dict) -> bytes:
    """Create a local, paginated evidence PDF using only Python's standard library."""
    lines = [
        "MICROSOFT DEFENDER FOR CLOUD - SECURITY ASSESSMENT",
        f"Collected (UTC): {snapshot.get('collected_at_utc', 'Unknown')}",
        f"Scope: {snapshot.get('subscription_count', 0)} accessible subscription(s)",
        "Read-only snapshot; source findings and limitations are listed below.",
        "",
        "EXECUTIVE SOURCE SUMMARY",
    ]
    safe_sources = {source: [_redact_report_value(row) for row in rows] for source, rows in snapshot.get("sources", {}).items()}
    for source, rows in safe_sources.items():
        status = snapshot.get("source_status", {}).get(source, {})
        lines.append(f"{source}: {len(rows)} record(s); {status}")
    for source, rows in safe_sources.items():
        lines.extend(["", source.replace("_", " ").upper(), "-" * 68])
        for index, row in enumerate(rows, 1):
            try:
                encoded = json.dumps(row, ensure_ascii=False, sort_keys=True, default=str)
            except (TypeError, ValueError):
                encoded = str(row)
            lines.extend(textwrap.wrap(f"{index}. {encoded}", width=100, break_long_words=True, break_on_hyphens=False) or [f"{index}. {{}}"])
    lines.extend(["", "SOURCE FAILURES"])
    failures = snapshot.get("failures", [])
    lines.extend(textwrap.wrap(json.dumps(failures, ensure_ascii=False, default=str), width=100) if failures else ["No collection failures were reported."])
    lines.extend(["", "LIMITATIONS"])
    for limitation in snapshot.get("limitations", []):
        lines.extend(textwrap.wrap(f"- {limitation}", width=100) or ["- "])

    per_page = 62
    page_lines = [lines[index:index + per_page] for index in range(0, len(lines), per_page)] or [[]]
    objects: list[bytes] = []
    page_ids = [4 + i * 2 for i in range(len(page_lines))]
    objects.extend([
        b"<< /Type /Catalog /Pages 2 0 R >>",
        (f"<< /Type /Pages /Kids [{' '.join(f'{pid} 0 R' for pid in page_ids)}] /Count {len(page_ids)} >>").encode("ascii"),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ])
    for page_no, page in enumerate(page_lines, 1):
        content = ["BT", "/F1 8 Tf", "42 760 Td", "10 TL"]
        for line in page:
            safe = line.encode("cp1252", errors="replace").decode("cp1252")
            safe = safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            content.append(f"({safe}) Tj T*")
        content.extend([f"(Page {page_no} of {len(page_lines)}) Tj", "ET"])
        stream = "\n".join(content).encode("cp1252", errors="replace")
        objects.append(f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 3 0 R >> >> /Contents {page_ids[page_no-1] + 1} 0 R >>".encode("ascii"))
        objects.append(f"<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream")
    pdf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for index, obj in enumerate(objects, 1):
        offsets.append(len(pdf))
        pdf.extend(f"{index} 0 obj\n".encode("ascii") + obj + b"\nendobj\n")
    xref_at = len(pdf)
    pdf.extend(f"xref\n0 {len(objects)+1}\n0000000000 65535 f \n".encode("ascii"))
    for offset in offsets[1:]:
        pdf.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
    pdf.extend(f"trailer\n<< /Size {len(objects)+1} /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF".encode("ascii"))
    return bytes(pdf)
