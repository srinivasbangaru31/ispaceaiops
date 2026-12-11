from unittest import TestCase
from unittest.mock import patch

from backend.tools.defender_cloud_tools import _arg_query, _assessments, _incidents, _resource_context, _scores


class DefenderCloudToolTests(TestCase):
    def test_resource_context_extracts_subscription_group_service_and_vm(self):
        context = _resource_context("/subscriptions/sub-123/resourceGroups/ProdRG/providers/Microsoft.Compute/virtualMachines/web-01")
        self.assertEqual(context["subscription_id"], "sub-123")
        self.assertEqual(context["resource_group"], "ProdRG")
        self.assertEqual(context["resource_name"], "web-01")
        self.assertEqual(context["resource_type"], "Microsoft.Compute/virtualMachines")
        self.assertEqual(context["service_name"], "Microsoft.Compute/virtualMachines")

    @patch("backend.tools.defender_cloud_tools.httpx.Client")
    @patch("backend.tools.defender_cloud_tools.get_credential")
    def test_incidents_expose_source_severity_and_actual_related_resource_context(self, get_credential, client_type):
        class Response:
            status_code = 200
            def raise_for_status(self):
                return None
            def json(self):
                return {"value": [{
                    "id": "incident-1", "displayName": "VM suspicious login", "severity": "high", "status": "active",
                    "alerts": [{"id": "alert-1", "title": "Unusual sign-in", "severity": "medium", "status": "new", "serviceSource": "Microsoft Defender for Cloud",
                                "evidence": [{"azureResourceId": "/subscriptions/sub-123/resourceGroups/ProdRG/providers/Microsoft.Compute/virtualMachines/web-01"}]}],
                }]}
        get_credential.return_value.get_token.return_value.token = "test-token"
        client = client_type.return_value.__enter__.return_value
        client.get.return_value = Response()
        rows = _incidents()
        incident = rows[0]
        self.assertEqual(incident["source_severity"], "high")
        self.assertEqual(incident["normalized_severity"], "High")
        self.assertEqual(incident["subscription_id"], "sub-123")
        self.assertEqual(incident["resource_group"], "ProdRG")
        self.assertEqual(incident["resource_name"], "web-01")
        self.assertEqual(incident["service_name"], "Microsoft.Compute/virtualMachines")
        self.assertEqual(incident["alerts"][0]["source_severity"], "medium")

    @patch("backend.tools.defender_cloud_tools.httpx.Client")
    @patch("backend.tools.defender_cloud_tools.get_credential")
    def test_resource_graph_uses_skip_token_until_full_result(self, get_credential, client_type):
        class Response:
            def __init__(self, payload):
                self.payload = payload
                self.status_code = 200
                self.headers = {}
            def json(self):
                return self.payload
            def raise_for_status(self):
                return None
        first = Response({"data": [{"id": "/resources/a"}], "resultTruncated": True, "$skipToken": "next"})
        second = Response({"data": [{"id": "/resources/b"}], "resultTruncated": "false"})
        client = client_type.return_value.__enter__.return_value
        client.post.side_effect = [first, second]
        get_credential.return_value.get_token.return_value.token = "test-token"
        rows = _arg_query("45cabc69-e0b9-4e23-913f-bb2b1cb70e66", "Resources | project id | order by id asc")
        self.assertEqual([row["id"] for row in rows], ["/resources/a", "/resources/b"])
        self.assertEqual(client.post.call_args_list[1].kwargs["json"]["options"]["$skipToken"], "next")

    @patch("backend.tools.defender_cloud_tools._read_resources")
    def test_assessment_preserves_source_severity_and_does_not_fabricate_risk(self, read_resources):
        read_resources.return_value = [{
            "name": "assessment-a",
            "properties": {
                "displayName": "Unencrypted disk",
                "status": {"code": "Unhealthy"},
                "metadata": {"severity": "High", "categories": ["Data"]},
                "resourceDetails": {"id": "/subscriptions/example/disk"},
            },
        }, {
            "name": "assessment-b",
            "properties": {"status": {"code": "Healthy"}, "metadata": {"severity": "VendorCustom"}},
        }]
        rows = _assessments("45cabc69-e0b9-4e23-913f-bb2b1cb70e66")
        self.assertEqual(rows[0]["source_severity"], "High")
        self.assertEqual(rows[0]["normalized_severity"], "High")
        self.assertIsNone(rows[0]["business_risk"])
        self.assertEqual(rows[1]["normalized_severity"], "Unknown / Unclassified")
        self.assertEqual(len(rows), 2)

    @patch("backend.tools.defender_cloud_tools._read_resources")
    def test_secure_score_retains_source_values_and_weight(self, read_resources):
        read_resources.return_value = [{"name": "ascScore", "properties": {"score": {"current": 20, "max": 40, "percentage": 0.5}, "weight": 67}}]
        rows = _scores("45cabc69-e0b9-4e23-913f-bb2b1cb70e66")
        self.assertEqual(rows[0]["current"], 20)
        self.assertEqual(rows[0]["maximum"], 40)
        self.assertEqual(rows[0]["percentage"], 0.5)
        self.assertEqual(rows[0]["weight"], 67)
