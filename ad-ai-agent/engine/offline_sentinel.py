"""
100% Offline Real-Time Active Directory Sentinel Daemon Engine.
"""
import os
import sys
import time
import socket
import json
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional
from engine.diagnostic_rules import ADHealthAnalyzer


class OfflineADSentinel:
    """Air-gapped Real-Time AD Health & Fault Sentinel."""

    def __init__(self, kb_path: str = "my_ad_knowledge_base.json", telemetry_path: str = "my_ad_live_telemetry.json", incidents_dir: str = "incidents"):
        self.kb_path = kb_path
        self.telemetry_path = telemetry_path
        self.incidents_dir = incidents_dir
        self.seen_incidents: Dict[str, float] = {}  # Deduplication registry: title -> timestamp
        self.suppression_seconds = 300  # 5 minutes alert suppression window

        if not os.path.exists(self.incidents_dir):
            os.makedirs(self.incidents_dir, exist_ok=True)

    def _load_json(self, path: str) -> Dict[str, Any]:
        if not os.path.exists(path):
            return {}
        try:
            with open(path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def check_dc_connectivity(self, hostname: str, port: int = 389, timeout: float = 2.0) -> bool:
        """Checks if a DC's LDAP or RPC port is responding over TCP socket."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                result = sock.connect_ex((hostname, port))
                return result == 0
        except Exception:
            return False

    def run_sentinel_cycle(self) -> List[Dict[str, Any]]:
        """Executes a single monitoring cycle and returns newly detected issues."""
        kb = self._load_json(self.kb_path)
        telemetry = self._load_json(self.telemetry_path)

        analyzer = ADHealthAnalyzer(kb, telemetry)
        issues = analyzer.run_all_checks()

        # Add socket port connectivity checks for DCs
        dcs = kb.get("domain_controllers", [])
        for dc in dcs:
            host = dc.get("hostname") or dc.get("name")
            if host:
                ldap_ok = self.check_dc_connectivity(host, 389)
                if not ldap_ok:
                    issues.append({
                        "category": "Connectivity",
                        "severity": "CRITICAL",
                        "title": f"Domain Controller Unreachable: {host} (Port 389 LDAP)",
                        "details": f"TCP port 389 (LDAP) on DC '{host}' failed socket connection check.",
                        "recommendation": f"Verify network firewall, IP routing, or restart NTDS service on {host}."
                    })

        new_incidents = []
        current_time = time.time()

        for issue in issues:
            title = issue["title"]
            last_seen = self.seen_incidents.get(title, 0)
            if (current_time - last_seen) > self.suppression_seconds:
                self.seen_incidents[title] = current_time
                incident_file = self._generate_incident_report(issue, kb)
                issue["incident_file"] = incident_file
                new_incidents.append(issue)

        return new_incidents

    def _generate_incident_report(self, issue: Dict[str, Any], kb: Dict[str, Any]) -> str:
        """Generates a detailed Markdown Incident Response Brief."""
        now_utc = datetime.now(timezone.utc)
        timestamp = now_utc.strftime("%Y%m%d_%H%M%S")
        clean_title = "".join(c if c.isalnum() else "_" for c in issue["title"])[:30]
        filename = f"Incident_{timestamp}_{clean_title}.md"
        filepath = os.path.join(self.incidents_dir, filename)

        forest = kb.get("forest_name", "Local AD Forest")
        ps_cmdlet, ps_rollback = self._build_offline_remediation_cmdlets(issue)

        content = f"""# 🚨 Active Directory Real-Time Incident Brief

**Forest**: `{forest}`  
**Timestamp (UTC)**: `{now_utc.strftime("%Y-%m-%d %H:%M:%S")}`  
**Severity**: `{issue['severity']}`  
**Category**: `{issue['category']}`  

---

## 1. Incident Overview
- **Title**: {issue['title']}
- **Details**: {issue['details']}

---

## 2. Impact Radius & Risk Assessment
- **Affected Components**: Domain Controllers, Authentication, or Replication within `{forest}`.
- **Risk Rating**: `{issue['severity']}`
- **Automated AI Diagnosis**: Detected by 100% Offline Air-Gapped Sentinel Engine.

---

## 3. Guided Remediation Steps
1. Review underlying service status: `{issue['recommendation']}`.
2. Preview the fix using `-WhatIf` mode before applying.
3. Keep the generated rollback script accessible in case reversal is needed.

---

## 4. Pre-built PowerShell Remediation Script (Dry-Run Preview)

```powershell
# Execute in -WhatIf mode
{ps_cmdlet} -WhatIf
```

---

## 5. Standalone Rollback Script

```powershell
# Inverse action script to revert changes if needed
{ps_rollback}
```

---
*Generated automatically by AD Sentinel Daemon (100% Offline Air-Gapped Engine)*
"""

        with open(filepath, "w", encoding="utf-8") as f:
            f.write(content)

        return filepath

    def _build_offline_remediation_cmdlets(self, issue: Dict[str, Any]) -> tuple:
        """Generates deterministic PowerShell remediation & rollback cmdlets offline."""
        title = issue["title"]
        if "Unassigned AD Subnet" in title:
            subnet = title.split(":")[-1].strip()
            cmdlet = f"Set-ADReplicationSubnet -Identity '{subnet}' -Site 'Default-First-Site-Name'"
            rollback = f"Set-ADReplicationSubnet -Identity '{subnet}' -Site $null"
        elif "Replication Failures" in title:
            dc = title.split(":")[-1].strip()
            cmdlet = f"repadmin /syncall {dc} /e /A /d /q"
            rollback = f"# Manual verification: repadmin /showrepl {dc}"
        else:
            cmdlet = f"# Remediation check for: {title}\nGet-ADDomainController -Filter *"
            rollback = f"# No rollback required for read-only check"

        return cmdlet, rollback
