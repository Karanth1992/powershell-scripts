"""
Unit and Integration Test Suite for AD AI Agent Engine.
"""
import unittest
import os
import json
from engine.ad_agent import ADAgent
from engine.diagnostic_rules import ADHealthAnalyzer
from engine.llm_tools import ADToolRegistry


class TestADAgentEngine(unittest.TestCase):

    def setUp(self):
        base_dir = os.path.dirname(os.path.dirname(__file__))
        self.mock_kb_path = os.path.join(base_dir, "samples", "mock_kb.json")
        self.mock_telemetry_path = os.path.join(base_dir, "samples", "mock_telemetry.json")

        with open(self.mock_kb_path, "r", encoding="utf-8") as f:
            self.kb = json.load(f)

        with open(self.mock_telemetry_path, "r", encoding="utf-8") as f:
            self.telemetry = json.load(f)

    def test_diagnostic_rules(self):
        analyzer = ADHealthAnalyzer(self.kb, self.telemetry)
        issues = analyzer.run_all_checks()
        
        self.assertGreater(len(issues), 0, "Analyzer should identify issues in mock data.")
        
        # Verify Unassigned Subnet detection
        subnet_issues = [i for i in issues if i["category"] == "Topology"]
        self.assertTrue(any("192.168.99.0/24" in i["title"] for i in subnet_issues))

        # Verify Replication failure detection
        repl_issues = [i for i in issues if i["category"] == "Replication"]
        self.assertTrue(any("1722" in i["details"] for i in repl_issues))

        # Verify KCC Event 1311
        kcc_issues = [i for i in issues if i["category"] == "Directory Services"]
        self.assertTrue(any(i["title"].startswith("KCC") for i in kcc_issues))

    def test_tool_registry(self):
        registry = ADToolRegistry(self.kb, self.telemetry)
        defs = registry.get_tool_definitions()
        self.assertEqual(len(defs), 3)

        # Query topology
        res = registry.execute_tool("query_ad_topology", {"category": "dcs", "filter_name": "DC01"})
        data = json.loads(res)
        self.assertIn("domain_controllers", data)
        self.assertEqual(len(data["domain_controllers"]), 1)
        self.assertEqual(data["domain_controllers"][0]["name"], "DC01")

    def test_agent_query_synthesis(self):
        agent = ADAgent(kb_path=self.mock_kb_path, telemetry_path=self.mock_telemetry_path)
        audit = agent.run_health_audit()
        self.assertEqual(audit["forest_name"], "corp.contoso.com")
        self.assertEqual(audit["domain_controllers_count"], 2)

        # Test offline query synthesis
        response = agent.ask("Why is DC02 failing replication?")
        self.assertIn("RPC server is unavailable", response)
        self.assertIn("1722", response)


if __name__ == "__main__":
    unittest.main()
