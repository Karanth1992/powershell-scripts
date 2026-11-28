"""
Tool declarations and graph search utilities available to the AI Agent LLM.
"""
from typing import Dict, Any, List, Optional
import json


class ADToolRegistry:
    """Provides structured tools for querying AD knowledge base and generating safe action plans."""

    def __init__(self, knowledge_base: Dict[str, Any], live_telemetry: Optional[Dict[str, Any]] = None):
        self.kb = knowledge_base
        self.telemetry = live_telemetry or {}

    def get_tool_definitions(self) -> List[Dict[str, Any]]:
        """Returns JSON schema definitions of tools for OpenAI / Gemini function calling."""
        return [
            {
                "name": "query_ad_topology",
                "description": "Searches the AD Knowledge Base for specific components (dcs, sites, subnets, fsmo, replication, groups).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "category": {
                            "type": "string",
                            "enum": ["dcs", "sites", "subnets", "fsmo", "replication", "groups", "all"],
                            "description": "Category of AD objects to retrieve."
                        },
                        "filter_name": {
                            "type": "string",
                            "description": "Optional substring filter to match object name or hostname."
                        }
                    },
                    "required": ["category"]
                }
            },
            {
                "name": "query_telemetry",
                "description": "Retrieves real-time telemetry metrics, DCDiag results, or event log alerts.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "metric_type": {
                            "type": "string",
                            "enum": ["replication_summary", "dcdiag_checks", "event_alerts", "all"],
                            "description": "Type of telemetry to fetch."
                        }
                    },
                    "required": ["metric_type"]
                }
            },
            {
                "name": "generate_remediation_plan",
                "description": "Generates a structured, safe remediation plan with dry-run PowerShell and rollback scripts.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "issue_title": {"type": "string", "description": "Short description of the issue being fixed."},
                        "target_component": {"type": "string", "description": "DC, Subnet, Site, or GPO being modified."},
                        "risk_level": {"type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"]},
                        "impact_analysis": {"type": "string", "description": "Assessment of affected users, DCs, or sites."},
                        "ps_action_cmdlet": {"type": "string", "description": "PowerShell command to resolve the issue."},
                        "ps_rollback_cmdlet": {"type": "string", "description": "Inverse PowerShell command to revert the action."}
                    },
                    "required": ["issue_title", "target_component", "risk_level", "impact_analysis", "ps_action_cmdlet", "ps_rollback_cmdlet"]
                }
            }
        ]

    def execute_tool(self, tool_name: str, arguments: Dict[str, Any]) -> str:
        """Executes a tool call against the loaded Knowledge Base or Telemetry payload."""
        if tool_name == "query_ad_topology":
            return self._query_ad_topology(arguments.get("category"), arguments.get("filter_name"))
        elif tool_name == "query_telemetry":
            return self._query_telemetry(arguments.get("metric_type"))
        elif tool_name == "generate_remediation_plan":
            return json.dumps(arguments, indent=2)
        else:
            return f"Error: Unknown tool '{tool_name}'"

    def _query_ad_topology(self, category: str, filter_name: Optional[str] = None) -> str:
        res = {}
        if category in ["dcs", "all"]:
            res["domain_controllers"] = self.kb.get("domain_controllers", [])
        if category in ["sites", "all"]:
            res["sites"] = self.kb.get("sites", [])
        if category in ["subnets", "all"]:
            res["subnets"] = self.kb.get("subnets", [])
        if category in ["fsmo", "all"]:
            res["fsmo_roles"] = self.kb.get("fsmo_roles", {})
        if category in ["replication", "all"]:
            res["replication_links"] = self.kb.get("replication_links", [])
        if category in ["groups", "all"]:
            res["privileged_groups"] = self.kb.get("privileged_groups", [])

        if filter_name:
            fn = filter_name.lower()
            filtered_res = {}
            for k, v in res.items():
                if isinstance(v, list):
                    filtered_res[k] = [
                        item for item in v
                        if fn in json.dumps(item).lower()
                    ]
                else:
                    filtered_res[k] = v
            res = filtered_res

        return json.dumps(res, indent=2)

    def _query_telemetry(self, metric_type: str) -> str:
        if metric_type == "replication_summary":
            return json.dumps(self.telemetry.get("replication_summary", []), indent=2)
        elif metric_type == "dcdiag_checks":
            return json.dumps(self.telemetry.get("dcdiag_checks", []), indent=2)
        elif metric_type == "event_alerts":
            return json.dumps(self.telemetry.get("event_alerts", []), indent=2)
        else:
            return json.dumps(self.telemetry, indent=2)
