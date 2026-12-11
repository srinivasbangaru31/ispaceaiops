from io import BytesIO
import json
from unittest import TestCase
from xml.etree import ElementTree
from zipfile import ZipFile

from backend.reporting import build_xlsx, build_security_xlsx, build_security_csv_zip, build_security_pdf
from backend.api import reports as report_api
from unittest.mock import patch


class ReportingTests(TestCase):
    def test_xlsx_contains_evidence_and_provenance_sheets(self):
        content = build_xlsx("Security report", {"source": "Azure", "read_only": True}, [
            {"name": "vm-01", "finding": "=unsafe formula text"},
        ])
        with ZipFile(BytesIO(content)) as workbook:
            self.assertIn("xl/worksheets/sheet1.xml", workbook.namelist())
            self.assertIn("xl/worksheets/sheet2.xml", workbook.namelist())
            evidence = workbook.read("xl/worksheets/sheet1.xml")
            metadata = workbook.read("xl/worksheets/sheet2.xml")
            ElementTree.fromstring(evidence)
            ElementTree.fromstring(metadata)
            self.assertIn(b"=unsafe formula text", evidence)
            self.assertIn(b"read_only", metadata)

    def test_xlsx_empty_report_is_still_valid(self):
        content = build_xlsx("Empty report", {}, [])
        with ZipFile(BytesIO(content)) as workbook:
            ElementTree.fromstring(workbook.read("xl/workbook.xml"))
            ElementTree.fromstring(workbook.read("xl/worksheets/sheet1.xml"))

    def test_complete_security_workbook_has_source_sheets_and_redacts_secrets(self):
        content = build_security_xlsx("Defender", {"scope": "all"}, {"assessments": [{"name": "Finding", "api_version": "2021-06-01", "client_secret": "dont-export"}], "alerts": []}, {"assessments": {"record_count": 1}}, [], ["partial source"])
        with ZipFile(BytesIO(content)) as archive:
            workbook = archive.read("xl/workbook.xml").decode()
            assessment_sheet = archive.read("xl/worksheets/sheet2.xml").decode()
            ElementTree.fromstring(archive.read("[Content_Types].xml"))
            self.assertIn("Executive Summary", workbook)
            self.assertIn("assessments", workbook)
            self.assertNotIn("dont-export", assessment_sheet)
            self.assertIn("[REDACTED]", assessment_sheet)

    def test_security_csv_zip_has_complete_source_files_and_formula_safety(self):
        snapshot = {"collected_at_utc": "2026-12-10T00:00:00Z", "subscription_count": 1, "sources": {"alerts": [{"name": "=HYPERLINK(\"bad\")", "source_severity": "High"}]}, "source_status": {"alerts": {"record_count": 1}}, "failures": [], "limitations": []}
        content = build_security_csv_zip(snapshot)
        with ZipFile(BytesIO(content)) as archive:
            manifest = json.loads(archive.read("manifest.json"))
            csv_content = archive.read("alerts.csv").decode("utf-8-sig")
        self.assertEqual(manifest["record_counts"]["alerts"], 1)
        self.assertIn("'=HYPERLINK", csv_content)

    def test_security_pdf_is_a_valid_paginated_pdf_with_records(self):
        content = build_security_pdf({"collected_at_utc": "now", "subscription_count": 1, "sources": {"alerts": [{"name": "AlertEvidence"}]}, "source_status": {}, "failures": [], "limitations": []})
        self.assertTrue(content.startswith(b"%PDF-1.4"))
        self.assertIn(b"AlertEvidence", content)
        self.assertIn(b"%%EOF", content)

    @patch("backend.api.reports.collect_security_intelligence")
    def test_download_all_formats_uses_one_fresh_snapshot(self, collect):
        collect.return_value = {"subscription_count": 1, "collected_at_utc": "now", "sources": {"alerts": [{"name": "evidence"}]}, "source_status": {"alerts": {"record_count": 1}}, "failures": [], "limitations": [], "read_only": True}
        response = report_api.export_defender_report("all", None)
        collect.assert_called_once_with(None)
        with ZipFile(BytesIO(response.body)) as archive:
            self.assertEqual(set(archive.namelist()), {"defender-security-assessment.xlsx", "defender-security-assessment-csv.zip", "defender-security-assessment.pdf", "snapshot-manifest.json"})
            self.assertTrue(archive.read("defender-security-assessment.pdf").startswith(b"%PDF-1.4"))
