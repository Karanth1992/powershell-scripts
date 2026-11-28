"""
Daemon Controller for 100% Offline Real-Time Active Directory Sentinel.
"""
import sys
import os
import time
import argparse
import json
from engine.offline_sentinel import OfflineADSentinel

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


def start_daemon(interval: int, kb_path: str, telemetry_path: str, single_run: bool = False):
    """Starts the real-time sentinel loop."""
    print("=================================================================")
    print("      AIR-GAPPED 100% OFFLINE REAL-TIME AD SENTINEL DAEMON       ")
    print("=================================================================")
    print(f"[*] Monitoring Interval: {interval} seconds")
    print(f"[*] Knowledge Base   : {kb_path}")
    print(f"[*] Live Telemetry   : {telemetry_path}")
    print("[*] Mode             : 100% Offline (No Internet / No Cloud APIs / No LLM)")
    print("[*] Press Ctrl+C to stop.\n")

    sentinel = OfflineADSentinel(kb_path=kb_path, telemetry_path=telemetry_path)

    cycle_count = 0
    try:
        while True:
            cycle_count += 1
            now_str = time.strftime("%H:%M:%S")
            print(f"[{now_str}] [Cycle #{cycle_count}] Scanning Active Directory health signals...")

            new_incidents = sentinel.run_sentinel_cycle()

            if new_incidents:
                print(f"\n🚨 [ALERT] Detected {len(new_incidents)} NEW Incident(s):")
                for inc in new_incidents:
                    print(f"   - [{inc['severity']}] {inc['title']}")
                    print(f"     Incident Brief: {inc.get('incident_file')}")
                print()
            else:
                print(f"[{now_str}] [Cycle #{cycle_count}] All checks normal. Zero incidents detected.")

            if single_run:
                break

            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[*] Sentinel Daemon stopped gracefully.")


def simulate_fault(telemetry_path: str):
    """Injects a simulated replication fault into live telemetry for PoC demonstration."""
    print("[*] Injecting simulated fault into Live Telemetry payload...")
    fault_data = {
        "collected_at": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "target_server": "DC-2.Karanth.Lab",
        "replication_summary": [
            {
                "target_dc": "DC-2.Karanth.Lab",
                "total_links": 4,
                "fails": 3,
                "percent_fail": 75.0,
                "last_error": "The RPC server is unavailable. (1722)"
            }
        ],
        "dcdiag_checks": [
            {
                "test_name": "Replications",
                "passed": False,
                "output_snippet": "Failed test Replications on DC-2.Karanth.Lab"
            }
        ],
        "event_alerts": [
            {
                "time_created": time.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "log_name": "Directory Service",
                "event_id": 1311,
                "level": "Error",
                "source": "NTDS KCC",
                "message": "The Knowledge Consistency Checker (KCC) detected that site link topology is broken."
            }
        ]
    }

    with open(telemetry_path, "w", encoding="utf-8") as f:
        json.dump(fault_data, f, indent=2)

    print(f"[+] Simulated fault injected successfully into '{telemetry_path}'.")
    print("[*] Triggering offline sentinel scan now...\n")

    sentinel = OfflineADSentinel(telemetry_path=telemetry_path)
    new_incidents = sentinel.run_sentinel_cycle()

    if new_incidents:
        print(f"🚨 [REAL-TIME ALERT DETECTED!] Created {len(new_incidents)} Incident Response Brief(s):")
        for inc in new_incidents:
            print(f"   - [{inc['severity']}] {inc['title']}")
            print(f"     Report File: {inc.get('incident_file')}")
    else:
        print("[!] No incidents triggered.")


def main():
    parser = argparse.ArgumentParser(description="100% Offline Real-Time AD Sentinel Controller")
    subparsers = parser.add_subparsers(dest="command", help="Commands")

    # Start
    start_p = subparsers.add_parser("start", help="Start real-time monitoring loop")
    start_p.add_argument("--interval", type=int, default=15, help="Scan interval in seconds")
    start_p.add_argument("--kb", default="my_ad_knowledge_base.json", help="KB JSON file")
    start_p.add_argument("--telemetry", default="my_ad_live_telemetry.json", help="Telemetry JSON file")
    start_p.add_argument("--once", action="store_true", help="Run a single scan cycle and exit")

    # Status
    status_p = subparsers.add_parser("status", help="Check daemon & incident metrics")
    status_p.add_argument("--incidents-dir", default="incidents", help="Incidents directory")

    # Simulate Fault
    sim_p = subparsers.add_parser("simulate-fault", help="Inject simulated fault to test real-time detection")
    sim_p.add_argument("--telemetry", default="my_ad_live_telemetry.json", help="Telemetry JSON file")

    args = parser.parse_args()

    if args.command == "start":
        start_daemon(args.interval, args.kb, args.telemetry, args.once)

    elif args.command == "status":
        inc_dir = args.incidents_dir
        count = len(os.listdir(inc_dir)) if os.path.exists(inc_dir) else 0
        print("=========================================================")
        print("         AD REAL-TIME SENTINEL DAEMON STATUS             ")
        print("=========================================================")
        print(f"Status            : Active / Ready")
        print(f"Engine Mode       : 100% Offline (Air-Gapped)")
        print(f"Incidents Generated: {count}")
        if count > 0:
            print("\nRecent Incident Briefs:")
            for item in sorted(os.listdir(inc_dir))[-5:]:
                print(f"  - {item}")

    elif args.command == "simulate-fault":
        simulate_fault(args.telemetry)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
