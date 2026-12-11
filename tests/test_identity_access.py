import unittest
from unittest.mock import Mock, patch

from backend.tools.identity_access_tools import (
    IdentityAccessError,
    _bounded_graph_audit,
    _pages,
    get_user_access_mapping,
    list_azure_role_assignments,
    list_entra_users,
)

SUB = "12345678-1234-1234-1234-123456789abc"
USER = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
GROUP = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"


class IdentityAccessTests(unittest.TestCase):
    def test_user_inventory_filters_and_pages_real_graph_rows(self):
        rows = [
            {"id": USER, "displayName": "Alex Example", "userPrincipalName": "alex@example.test", "userType": "Member"},
            {"id": "cccccccc-cccc-cccc-cccc-cccccccccccc", "displayName": "Taylor Guest", "userPrincipalName": "taylor@example.test", "userType": "Guest"},
        ]
        with patch("backend.tools.identity_access_tools._scope"), \
             patch("backend.tools.identity_access_tools._graph_rows", return_value=rows), \
             patch("backend.tools.identity_access_tools._metadata", return_value={"read_only": True, "source": "Graph"}):
            result = list_entra_users(SUB, search="guest", limit=1)
        self.assertEqual(1, result["total"])
        self.assertEqual("Taylor Guest", result["users"][0]["displayName"])
        self.assertTrue(result["read_only"])

    def test_rbac_role_names_are_resolved_from_arm_role_definitions(self):
        role_id = f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/role-id"
        assignments = [{"id": "assignment-id", "properties": {
            "principalId": USER, "principalType": "User", "roleDefinitionId": role_id,
            "scope": f"/subscriptions/{SUB}", "condition": None,
        }}]
        definitions = [{"id": role_id, "properties": {"roleName": "Owner"}}]
        with patch("backend.tools.identity_access_tools._scope"), \
             patch("backend.tools.identity_access_tools._arm_rows", side_effect=[assignments, definitions]), \
             patch("backend.tools.identity_access_tools._metadata", return_value={"read_only": True}):
            result = list_azure_role_assignments(SUB)
        self.assertEqual("Owner", result["role_assignments"][0]["role_name"])
        self.assertTrue(result["read_only"])

    def test_user_access_mapping_includes_transitive_group_roles_but_is_partial(self):
        user = {"id": USER, "displayName": "Alex Example", "userPrincipalName": "alex@example.test", "userType": "Member"}
        assignment = {"principal_id": GROUP, "role_name": "Reader", "scope": f"/subscriptions/{SUB}"}
        resource = Mock(id=f"/subscriptions/{SUB}/resourceGroups/ops/providers/Microsoft.Compute/virtualMachines/vm1",
                        name="vm1", type="Microsoft.Compute/virtualMachines", location="eastus")
        with patch("backend.tools.identity_access_tools._scope"), \
             patch("backend.tools.identity_access_tools._graph_object", return_value=user), \
             patch("backend.tools.identity_access_tools.get_user_groups", return_value={"groups": [{"id": GROUP, "displayName": "Ops"}]}), \
             patch("backend.tools.identity_access_tools.list_azure_role_assignments", return_value={"role_assignments": [assignment]}), \
             patch("backend.tools.identity_access_tools.ResourceManagementClient") as resource_client, \
             patch("backend.tools.identity_access_tools._metadata", return_value={"read_only": True}):
            resource_client.return_value.resources.list.return_value = [resource]
            result = get_user_access_mapping(SUB, USER)
        self.assertEqual([assignment], result["role_assignments"])
        self.assertEqual("Transitive group assignment", result["resources"][0]["assignment_kind"])
        self.assertFalse(result["complete_effective_access"])

    def test_audit_query_rejects_unbounded_windows(self):
        with patch("backend.tools.identity_access_tools._scope"):
            with self.assertRaises(ValueError):
                _bounded_graph_audit(SUB, "auditLogs/signIns", 31, 100, "createdDateTime")

    def test_graph_permission_errors_are_reported_without_hiding_missing_consent(self):
        response = Mock(status_code=403, ok=False)
        with patch("backend.tools.identity_access_tools._session") as get_session:
            get_session.return_value.get.return_value = response
            with self.assertRaises(IdentityAccessError) as raised:
                _pages("https://graph.microsoft.com/v1.0/users", {"Authorization": "Bearer test"}, "graph.microsoft.com")
        self.assertEqual(403, raised.exception.status_code)
        self.assertIn("delegated Graph consent", str(raised.exception))
        get_session.return_value.post.assert_not_called()


if __name__ == "__main__":
    unittest.main()
