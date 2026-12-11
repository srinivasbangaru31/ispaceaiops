import unittest
from pathlib import Path
from unittest.mock import patch

from backend.orchestrator.router import route_question
from backend.azure_tools import get_azure_cli_config_dir
from backend.tools.azure_monitor_tools import validate_resource_id
from backend.azure_tools import list_app_service_backups, list_security_assessments


class HelpdeskRoutingTests(unittest.TestCase):
    def test_azure_cli_uses_project_local_profile_by_default(self):
        with patch.dict("os.environ", {"TECHOPS_AZURE_CONFIG_DIR": ""}, clear=False):
            config_dir = get_azure_cli_config_dir()
        self.assertEqual(config_dir, Path(__file__).resolve().parents[1] / ".local" / "azure-cli")

    def test_routes_common_support_topics_to_specialists(self):
        cases = {
            "Azure Activity Log for a VM": "azure",
            "Could you provide the Sabrina Prod subscription VM list?": "azure",
            "How many VMs are running in subscription Sabrina Prod?": "azure",
            "Defender for Cloud vulnerability incident": "soc",
            "Show current security recommendations across subscriptions": "soc",
            "Show the Secure Score and posture": "soc",
            "Who has Owner access to the production subscription?": "iam",
            "List all users with Contributor permissions": "iam",
            "AWS IAM policies for EC2": "aws",
            "GitHub Actions Docker deployment failed": "devops",
            "MongoDB slow query and backup restore": "database",
            "Active Directory DNS and VPN issue": "infrastructure",
        }
        for question, expected in cases.items():
            with self.subTest(question=question):
                self.assertEqual(route_question(question), expected)


    def test_resource_id_must_be_for_selected_subscription(self):
        validate_resource_id(
            "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-1",
            "sub-1",
        )


    def test_resource_id_rejects_other_subscription_and_malformed_paths(self):
        for resource_id in (
            "/subscriptions/sub-2/resourceGroups/rg/providers/Microsoft.Compute/virtualMachines/vm-1",
            "not-an-arm-resource-id",
        ):
            with self.subTest(resource_id=resource_id):
                with self.assertRaises(ValueError):
                    validate_resource_id(resource_id, "sub-1")

    @patch("backend.azure_tools._arm_get_pages")
    def test_security_assessments_return_only_unhealthy_with_severity_and_fix(self, get_pages):
        get_pages.return_value = [
            {"name": "a", "properties": {"displayName": "TLS", "status": {"code": "Unhealthy"}, "metadata": {"severity": "High", "description": "Weak TLS", "remediationDescription": "Require TLS 1.2"}, "resourceDetails": {"id": "/subscriptions/x/app"}}},
            {"name": "b", "properties": {"displayName": "Healthy", "status": {"code": "Healthy"}, "metadata": {"severity": "Low"}}},
        ]
        result = list_security_assessments("00000000-0000-0000-0000-000000000001")
        self.assertEqual(result["total_unhealthy"], 1)
        finding = result["findings"][0]
        self.assertEqual(finding["severity"], "High")
        self.assertEqual(finding["recommendation"], "Require TLS 1.2")

    @patch("backend.azure_tools._arm_get_pages")
    def test_app_backup_history_never_returns_storage_secret_fields(self, get_pages):
        get_pages.return_value = [{"name": "b1", "properties": {"status": "Succeeded", "storageAccountUrl": "https://secret.example/?sig=secret", "created": "2026-01-01T00:00:00Z"}}]
        result = list_app_service_backups(
            "00000000-0000-0000-0000-000000000001",
            "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg/providers/Microsoft.Web/sites/app",
        )
        self.assertEqual(result["backups"][0]["status"], "Succeeded")
        self.assertNotIn("storageAccountUrl", result["backups"][0])

    def test_app_backup_history_rejects_resource_from_another_subscription(self):
        with self.assertRaises(ValueError):
            list_app_service_backups(
                "00000000-0000-0000-0000-000000000001",
                "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg/providers/Microsoft.Web/sites/app",
            )


if __name__ == "__main__":
    unittest.main()
