import unittest
from unittest.mock import Mock, patch

from backend.tools.cost_management_tools import query_actual_cost
from backend.tools.storage_configuration_tools import assess_storage_configuration
from backend.tools.azure_monitor_tools import get_activity_logs


class CostQueryTests(unittest.TestCase):
    subscription_id = "12345678-1234-1234-1234-123456789abc"

    def test_actual_cost_sums_by_currency_without_mixing(self):
        response = Mock(is_error=False)
        response.json.return_value = {"properties": {
            "columns": [{"name": "PreTaxCost"}, {"name": "Currency"}, {"name": "UsageDate"},
                        {"name": "ResourceId"}, {"name": "ServiceName"}],
            "rows": [[10.5, "USD", 20260101, "/subscriptions/x/vm/a", "Compute"],
                     [4.0, "EUR", 20260102, "/subscriptions/x/vm/b", "Storage"],
                     [5.0, "USD", 20251231, "/subscriptions/x/vm/a", "Compute"]],
        }}
        with patch("backend.tools.cost_management_tools.get_credential") as credential, \
                patch("backend.tools.cost_management_tools.httpx.post", return_value=response) as post:
            credential.return_value.get_token.return_value.token = "fake"
            result = query_actual_cost(self.subscription_id, "2026-01-01", "2026-01-02", "2025-12-31", "2025-12-31")
        self.assertEqual(result["totals_by_currency"], {"USD": 10.5, "EUR": 4.0})
        self.assertEqual(result["comparison_totals_by_currency"], {"USD": 5.0})
        self.assertEqual(result["top_resources"][0]["usage_date"], "2026-01-01")
        self.assertFalse(result["estimate"])
        self.assertIn("ActualCost", post.call_args.kwargs["json"]["type"])

    def test_invalid_period_is_rejected_before_azure_request(self):
        with patch("backend.tools.cost_management_tools.httpx.post") as post:
            with self.assertRaisesRegex(ValueError, "on or before"):
                query_actual_cost(self.subscription_id, "2026-02-02", "2026-02-01")
        post.assert_not_called()


class StorageAssessmentTests(unittest.TestCase):
    subscription_id = "12345678-1234-1234-1234-123456789abc"

    def test_security_findings_come_from_returned_configuration(self):
        resource = {"name": "logs", "resource_group": "rg-app",
                    "resource_id": f"/subscriptions/{self.subscription_id}/resourceGroups/rg-app/providers/Microsoft.Storage/storageAccounts/logs"}
        account = {"name": "logs", "id": resource["resource_id"], "location": "eastus",
                   "sku": {"name": "Standard_LRS"},
                   "properties": {"allowBlobPublicAccess": True, "publicNetworkAccess": "Enabled",
                                  "supportsHttpsTrafficOnly": False, "minimumTlsVersion": "TLS1_0",
                                  "networkAcls": {"defaultAction": "Allow", "ipRules": [], "virtualNetworkRules": []},
                                  "encryption": {"keySource": "Microsoft.Storage", "services": {"blob": {"enabled": True}}},
                                  "blobServices": {"default": {"deleteRetentionPolicy": {"enabled": False}}}}}
        with patch("backend.tools.storage_configuration_tools._get", return_value=account):
            result = assess_storage_configuration(self.subscription_id, [resource])
        titles = {finding["title"] for finding in result["accounts"][0]["findings"]}
        self.assertIn("Anonymous blob access is allowed", titles)
        self.assertIn("Secure transfer is not enforced", titles)
        self.assertIn("Blob soft delete is not enabled", titles)
        self.assertTrue(result["read_only"])

    def test_only_storage_ids_in_selected_subscription_are_accepted(self):
        with patch("backend.tools.storage_configuration_tools._get") as get:
            result = assess_storage_configuration(self.subscription_id, [{"resource_id": "/subscriptions/other/resourceGroups/x/providers/Microsoft.Storage/storageAccounts/y"}])
        self.assertEqual(result["failed_count"], 1)
        get.assert_not_called()


class ActivityLogSearchTests(unittest.TestCase):
    def test_search_matches_actual_log_fields_and_keeps_source_timestamp(self):
        from datetime import datetime, timezone

        failed = Mock()
        failed.event_timestamp = datetime(2026, 12, 9, 12, 30, tzinfo=timezone.utc)
        failed.operation_name.localized_value = "Restart Virtual Machine"
        failed.status.localized_value = "Failed"
        failed.resource_group_name = "prod-rg"
        failed.resource_id = "/subscriptions/sub/resourceGroups/prod-rg/providers/Microsoft.Compute/virtualMachines/vm1"
        failed.level = "Error"
        failed.correlation_id = "corr-123"
        failed.description = "Operation was denied"
        success = Mock()
        success.event_timestamp = datetime(2026, 12, 9, 12, 20, tzinfo=timezone.utc)
        success.operation_name.localized_value = "Start Virtual Machine"
        success.status.localized_value = "Succeeded"
        success.resource_group_name = "dev-rg"
        success.resource_id = "/subscriptions/sub/resourceGroups/dev-rg/providers/Microsoft.Compute/virtualMachines/vm2"
        success.level = "Informational"
        success.correlation_id = "corr-456"
        success.description = "Started"
        with patch("backend.tools.azure_monitor_tools.get_monitor_client") as get_client:
            get_client.return_value.activity_logs.list.return_value = [failed, success]
            result = get_activity_logs("12345678-1234-1234-1234-123456789abc", 24, "failed")
        self.assertEqual(result["total_events"], 1)
        self.assertEqual(result["events"][0]["correlation_id"], "corr-123")
        self.assertEqual(result["events"][0]["timestamp"], "2026-12-09T12:30:00+00:00")


if __name__ == "__main__":
    unittest.main()
