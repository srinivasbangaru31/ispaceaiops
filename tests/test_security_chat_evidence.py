import unittest
from unittest.mock import AsyncMock, patch

from backend.orchestrator.supervisor import _with_security_evidence, process_question


class SecurityChatEvidenceTests(unittest.IsolatedAsyncioTestCase):
    def test_security_prompt_requires_results_before_optional_commands(self):
        prompt = _with_security_evidence("తెలుగులో critical vulnerabilities ఎన్ని?", {
            "status": "available",
            "sources": {"assessments": {"total_records": 7, "summary_counts": {"normalized_severity:Critical": 2, "normalized_severity:High": 5}, "included_records": [], "omitted_records": 7}},
        })
        self.assertIn("Critical/High/Medium/Low/Informational breakdown", prompt)
        self.assertIn("Do not replace available results with Azure CLI commands", prompt)
        self.assertIn("summary_counts", prompt)

    async def test_local_security_chat_uses_live_evidence(self):
        evidence = {"status": "available", "sources": {"alerts": {"total_records": 1, "included_records": [{"name": "sample alert"}], "omitted_records": 0}}}
        with patch("backend.orchestrator.supervisor._security_evidence", new=AsyncMock(return_value=evidence)) as get_evidence, patch("backend.orchestrator.supervisor.ask_ai", new=AsyncMock(return_value="Evidence based answer")) as ask:
            result = await process_question("Show Defender for Cloud security alerts", provider="ollama")
        get_evidence.assert_awaited_once()
        self.assertIn("sample alert", ask.await_args.kwargs["question"])
        self.assertEqual(result["selected_agent"], "soc")
        self.assertEqual(result["evidence"], evidence)

    async def test_external_provider_does_not_receive_security_evidence(self):
        with patch("backend.orchestrator.supervisor._security_evidence", new=AsyncMock()) as get_evidence, patch("backend.orchestrator.supervisor.ask_ai", new=AsyncMock(return_value="General guidance")) as ask:
            result = await process_question("Show Defender for Cloud security alerts", provider="openai")
        get_evidence.assert_not_awaited()
        self.assertNotIn("sample alert", ask.await_args.kwargs["question"])
        self.assertEqual(result["evidence"]["status"], "not_retrieved")
