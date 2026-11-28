"""
Core AI Orchestrator Agent for Active Directory Monitoring, Diagnostics, and Action Planning.
"""
import os
import json
from typing import Dict, Any, Optional, List
from engine.diagnostic_rules import ADHealthAnalyzer
from engine.llm_tools import ADToolRegistry


class ADAgent:
    """Active Directory AI Operations Agent."""

    def __init__(self, kb_path: str = "ad_knowledge_base.json", telemetry_path: Optional[str] = None):
        self.kb_path = kb_path
        self.telemetry_path = telemetry_path
        self.kb: Dict[str, Any] = self._load_json(kb_path)
        self.telemetry: Dict[str, Any] = self._load_json(telemetry_path) if telemetry_path else {}
        
        self.analyzer = ADHealthAnalyzer(self.kb, self.telemetry)
        self.tool_registry = ADToolRegistry(self.kb, self.telemetry)

    def _load_json(self, path: Optional[str]) -> Dict[str, Any]:
        if not path or not os.path.exists(path):
            return {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception as e:
            print(f"[!] Warning: Failed to parse JSON at '{path}': {e}")
            return {}

    def run_health_audit(self) -> Dict[str, Any]:
        """Runs heuristic rule checks and returns structured findings."""
        findings = self.analyzer.run_all_checks()
        return {
            "forest_name": self.kb.get("forest_name", "Unknown"),
            "domain_controllers_count": len(self.kb.get("domain_controllers", [])),
            "total_issues_found": len(findings),
            "findings": findings
        }

    def ask(self, user_query: str) -> str:
        """Processes a diagnostic query from an AD administrator.
        
        Uses LLM API if GEMINI_API_KEY or OPENAI_API_KEY is available, or returns
        a rich local diagnostic synthesis based on the graph & rule engine.
        """
        gemini_key = os.environ.get("GEMINI_API_KEY")
        openai_key = os.environ.get("OPENAI_API_KEY")

        if gemini_key:
            return self._query_gemini(user_query)
        elif openai_key:
            return self._query_openai(user_query)
        else:
            return self._query_local_fallback(user_query)

    def _query_local_fallback(self, user_query: str) -> str:
        """Fallback offline reasoning synthesis when running without cloud LLM keys."""
        audit = self.run_health_audit()
        findings = audit["findings"]

        response_lines = [
            "### [AD AI Agent - Offline Diagnostic Reasoning Engine]",
            f"**Forest Scope**: `{audit['forest_name']}` | **DCs Managed**: {audit['domain_controllers_count']}",
            f"**Query**: \"{user_query}\"",
            ""
        ]

        if not findings:
            response_lines.append("[PASS] **Health Status**: All heuristic diagnostic checks passed cleanly! No topology or replication issues detected.")
        else:
            response_lines.append(f"[ALERT] **Detected Issues ({len(findings)})**:")
            for idx, issue in enumerate(findings, 1):
                response_lines.append(f"  {idx}. **[{issue['severity']}] {issue['title']}**")
                response_lines.append(f"     - *Category*: {issue['category']}")
                response_lines.append(f"     - *Details*: {issue['details']}")
                response_lines.append(f"     - *Recommendation*: {issue['recommendation']}\n")

        # Basic context lookup matching
        query_lower = user_query.lower()
        if "fsmo" in query_lower:
            roles = self.kb.get("fsmo_roles", {})
            response_lines.append("📌 **FSMO Role Topology Snapshot**:")
            for r, h in roles.items():
                response_lines.append(f"  - `{r}`: {h}")

        elif "dc" in query_lower or "domain controller" in query_lower:
            dcs = self.kb.get("domain_controllers", [])
            response_lines.append("📌 **Domain Controllers Snapshot**:")
            for dc in dcs:
                response_lines.append(f"  - DC `{dc.get('name')}` | Site: `{dc.get('site')}` | IP: `{dc.get('ipv4_address')}` | OS: `{dc.get('operating_system')}`")

        return "\n".join(response_lines)

    def _query_gemini(self, user_query: str) -> str:
        try:
            from google import genai
            client = genai.Client()
            system_prompt = (
                "You are an expert Active Directory Architect AI Agent. Analyze the provided AD Knowledge Base "
                "and Telemetry data to answer administrator troubleshooting questions accurately and concisely."
            )
            context = f"Knowledge Base:\n{json.dumps(self.kb, indent=2)}\nTelemetry:\n{json.dumps(self.telemetry, indent=2)}"
            full_prompt = f"{system_prompt}\n\n{context}\n\nUser Question: {user_query}"
            
            response = client.models.generate_content(
                model="gemini-2.5-flash",
                contents=full_prompt,
            )
            return response.text
        except Exception as e:
            return f"[!] Gemini API Error: {e}\n\nFalling back to local reasoning:\n" + self._query_local_fallback(user_query)

    def _query_openai(self, user_query: str) -> str:
        try:
            import openai
            client = openai.OpenAI()
            context = f"Knowledge Base:\n{json.dumps(self.kb, indent=2)}\nTelemetry:\n{json.dumps(self.telemetry, indent=2)}"
            response = client.chat.completions.create(
                model="gpt-4o",
                messages=[
                    {"role": "system", "content": "You are an expert Active Directory Architect AI Agent."},
                    {"role": "user", "content": f"{context}\n\nUser Question: {user_query}"}
                ]
            )
            return response.choices[0].message.content
        except Exception as e:
            return f"[!] OpenAI API Error: {e}\n\nFalling back to local reasoning:\n" + self._query_local_fallback(user_query)
