"""
Active Directory AI Agent Command-Line Interface (CLI).
"""
import sys
import os
import argparse
import shutil
import subprocess
import json
from engine.ad_agent import ADAgent

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")



def run_powershell_collector(script_name: str, output_file: str):
    """Executes a PowerShell collector script."""
    script_path = os.path.join(os.path.dirname(__file__), "collector", script_name)
    if not os.path.exists(script_path):
        print(f"[!] Error: Collector script not found at {script_path}")
        sys.exit(1)
    
    # Use Windows PowerShell 5.1 while it is present (the GroupPolicy parts of
    # discovery are not yet verified on PowerShell 7). Fall back to pwsh when
    # 5.1 is missing: it is deprecated and becomes an optional feature in
    # future Windows releases.
    ps_host = shutil.which("powershell.exe") or shutil.which("pwsh") or "powershell.exe"
    cmd = [ps_host, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", script_path, "-OutputPath", output_file]
    print(f"[*] Running PowerShell collector: {script_name}...")
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
        print(res.stdout)
    except subprocess.CalledProcessError as e:
        print(f"[!] Collector execution failed with exit code {e.returncode}:")
        print(e.stderr or e.stdout)


def main():
    parser = argparse.ArgumentParser(
        description="AI-Powered Active Directory Monitoring & Operational Agent CLI"
    )
    subparsers = parser.add_subparsers(dest="command", help="Available Commands")

    # 1. Discover Command
    discover_parser = subparsers.add_parser("discover", help="Run read-only AD topology discovery")
    discover_parser.add_argument("--output", default="ad_knowledge_base.json", help="Path for KB JSON")

    # 2. Telemetry Command
    telemetry_parser = subparsers.add_parser("telemetry", help="Gather live DC telemetry (DCDiag, Repadmin, Logs)")
    telemetry_parser.add_argument("--output", default="ad_live_telemetry.json", help="Path for Telemetry JSON")

    # 3. Audit Command
    audit_parser = subparsers.add_parser("audit", help="Run health audit checks against local KB & Telemetry")
    audit_parser.add_argument("--kb", default="ad_knowledge_base.json", help="Path to KB JSON")
    audit_parser.add_argument("--telemetry", default="ad_live_telemetry.json", help="Path to Telemetry JSON")

    # 4. Ask Command
    ask_parser = subparsers.add_parser("ask", help="Ask the AI agent a diagnostic or architecture question")
    ask_parser.add_argument("query", type=str, help="Question or prompt for the AI Agent")
    ask_parser.add_argument("--kb", default="ad_knowledge_base.json", help="Path to KB JSON")
    ask_parser.add_argument("--telemetry", default="ad_live_telemetry.json", help="Path to Telemetry JSON")

    # 5. Plan Command
    plan_parser = subparsers.add_parser("plan", help="Generate a safe remediation plan for an issue")
    plan_parser.add_argument("--title", required=True, help="Short issue title")
    plan_parser.add_argument("--target", required=True, help="Target component (e.g. DC01, Subnet-10.0.0.0/24)")
    plan_parser.add_argument("--cmdlet", required=True, help="PowerShell remediation command")
    plan_parser.add_argument("--rollback", required=True, help="Inverse rollback PowerShell command")
    plan_parser.add_argument("--risk", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL"], default="MEDIUM")
    plan_parser.add_argument("--output", default="remediation_plan.json", help="Output plan JSON file")

    args = parser.parse_args()

    if args.command == "discover":
        run_powershell_collector("Get-ADAgentDiscovery.ps1", args.output)

    elif args.command == "telemetry":
        run_powershell_collector("Get-ADLiveTelemetry.ps1", args.output)

    elif args.command == "audit":
        agent = ADAgent(kb_path=args.kb, telemetry_path=args.telemetry)
        report = agent.run_health_audit()
        print("\n=======================================================")
        print("          ACTIVE DIRECTORY HEALTH AUDIT                ")
        print("=======================================================")
        print(f"Forest: {report['forest_name']} | DCs: {report['domain_controllers_count']}")
        print(f"Total Health Alerts: {report['total_issues_found']}\n")
        
        for idx, item in enumerate(report["findings"], 1):
            print(f"[{idx}] [{item['severity']}] {item['title']}")
            print(f"    Category      : {item['category']}")
            print(f"    Details       : {item['details']}")
            print(f"    Recommendation: {item['recommendation']}\n")

    elif args.command == "ask":
        agent = ADAgent(kb_path=args.kb, telemetry_path=args.telemetry)
        answer = agent.ask(args.query)
        print("\n" + answer + "\n")

    elif args.command == "plan":
        plan_data = {
            "issue_title": args.title,
            "target_component": args.target,
            "risk_level": args.risk,
            "impact_analysis": f"Remediation action affecting {args.target}.",
            "ps_action_cmdlet": args.cmdlet,
            "ps_rollback_cmdlet": args.rollback
        }
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(plan_data, f, indent=2)
        print(f"[+] Remediation plan written to '{args.output}'.")
        print(f"    Execute with: powershell -File .\\remediation\\Invoke-ADAgentAction.ps1 -PlanJsonPath .\\{args.output} -DryRun")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
