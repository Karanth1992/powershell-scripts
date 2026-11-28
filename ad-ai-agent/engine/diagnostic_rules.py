"""
Rule-Based Diagnostic Heuristics for Active Directory Topology and Live Telemetry.
"""
from typing import Dict, Any, List


class ADHealthAnalyzer:
    """Analyzes Active Directory baseline graph and live telemetry snapshot for health issues."""

    def __init__(self, knowledge_base: Dict[str, Any], live_telemetry: Dict[str, Any] = None):
        self.kb = knowledge_base
        self.telemetry = live_telemetry or {}

    def run_all_checks(self) -> List[Dict[str, Any]]:
        """Executes all diagnostic rules and returns a list of detected issues."""
        issues = []
        issues.extend(self.check_fsmo_placement())
        issues.extend(self.check_subnets_coverage())
        issues.extend(self.check_replication_failures())
        issues.extend(self.check_dcdiag_failures())
        issues.extend(self.check_event_alerts())
        return issues

    def check_fsmo_placement(self) -> List[Dict[str, Any]]:
        """Verifies that all FSMO role holders are online and assigned to valid DCs."""
        issues = []
        fsmo = self.kb.get("fsmo_roles", {})
        dcs = {dc["hostname"].lower(): dc for dc in self.kb.get("domain_controllers", [])}

        for role_name, holder_host in fsmo.items():
            found = False
            for dc_host in dcs:
                if dc_host in holder_host.lower():
                    found = True
                    break
            if not found:
                issues.append({
                    "category": "FSMO",
                    "severity": "CRITICAL",
                    "title": f"FSMO Role Holder Unreachable or Missing: {role_name}",
                    "details": f"FSMO role '{role_name}' is assigned to '{holder_host}', which was not found in active DCs list.",
                    "recommendation": f"Investigate connectivity to {holder_host} or seize role to a healthy Domain Controller."
                })
        return issues

    def check_subnets_coverage(self) -> List[Dict[str, Any]]:
        """Identifies subnets that are unassigned to any Active Directory site."""
        issues = []
        subnets = self.kb.get("subnets", [])
        for sub in subnets:
            site = sub.get("site", "")
            if not site or site.lower() in ["unassigned", "none", ""]:
                issues.append({
                    "category": "Topology",
                    "severity": "MEDIUM",
                    "title": f"Unassigned AD Subnet: {sub.get('name')}",
                    "details": f"Subnet '{sub.get('name')}' is defined in AD but not associated with an Active Directory Site.",
                    "recommendation": "Assign the subnet to the appropriate physical AD Site to prevent slow client logons and out-of-site DC auth."
                })
        return issues

    def check_replication_failures(self) -> List[Dict[str, Any]]:
        """Parses repadmin summary metrics for failed replication links."""
        issues = []
        repl_summary = self.telemetry.get("replication_summary", [])
        for item in repl_summary:
            fails = item.get("fails", 0)
            target = item.get("target_dc", "Unknown")
            last_err = item.get("last_error", "")
            if fails > 0:
                issues.append({
                    "category": "Replication",
                    "severity": "HIGH" if fails > 2 else "MEDIUM",
                    "title": f"Replication Failures on DC: {target}",
                    "details": f"Domain Controller '{target}' reported {fails} failed replication links. Last error: '{last_err}'.",
                    "recommendation": f"Run 'repadmin /showrepl {target}' and verify RPC (port 135/49152-65535) & DNS connectivity."
                })
        return issues

    def check_dcdiag_failures(self) -> List[Dict[str, Any]]:
        """Checks for failed DCDiag tests."""
        issues = []
        dcdiag_checks = self.telemetry.get("dcdiag_checks", [])
        for check in dcdiag_checks:
            test_name = check.get("test_name")
            passed = check.get("passed", True)
            if not passed:
                issues.append({
                    "category": "DCDiag",
                    "severity": "HIGH",
                    "title": f"DCDiag Test Failed: {test_name}",
                    "details": f"Health check '{test_name}' failed on DC {self.telemetry.get('target_server')}.",
                    "recommendation": f"Review DCDiag output for '{test_name}' and address identified underlying service/network issues."
                })
        return issues

    def check_event_alerts(self) -> List[Dict[str, Any]]:
        """Evaluates critical Event Log occurrences."""
        issues = []
        event_alerts = self.telemetry.get("event_alerts", [])
        for evt in event_alerts:
            event_id = evt.get("event_id")
            if event_id == 1311:
                issues.append({
                    "category": "Directory Services",
                    "severity": "HIGH",
                    "title": "KCC Topology Calculation Failure (Event 1311)",
                    "details": f"The Knowledge Consistency Checker (KCC) failed to construct a complete replication path: {evt.get('message')}",
                    "recommendation": "Verify site links and bridgehead DC availability."
                })
            elif event_id == 4012:
                issues.append({
                    "category": "DFSR",
                    "severity": "CRITICAL",
                    "title": "DFSR SYSVOL Replication Disabed (Event 4012)",
                    "details": f"DFSR replication has stopped because the partner DC has been disconnected longer than MaxOfflineTimeInDays.",
                    "recommendation": "Perform non-authoritative DFSR restoration (wmic /namespace:\\root\\microsoftdfs path dfsrreplicatedfolderinfo call setonline)."
                })
        return issues
