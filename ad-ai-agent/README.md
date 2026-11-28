# AI-Powered Active Directory Monitoring & Operational Agent (`ad-ai-agent`)

An enterprise-grade, safety-first AI agent designed to discover, baseline, monitor, troubleshoot, and safely remediate Active Directory Domain Services (ADDS) environments.

---

## Key Features

1. **Phase 1: Read-Only Baseline Topology Discovery**:
   - Harvests Forest/Domain hierarchy, FSMO role placement, Domain Controllers, AD Sites, Subnets, Site Links, and privileged group memberships.
   - Outputs a standard UTF-8 JSON Knowledge Graph (`ad_knowledge_base.json`).

2. **Phase 2: Live Health Telemetry & Diagnostic Reasoning Engine**:
   - Parses real-time `DCDiag` checks, `Repadmin` summary status, and Directory Service event log alerts (Kerberos, DFSR 4012, KCC 1311).
   - Combines heuristic rule checks (`diagnostic_rules.py`) with LLM tool-calling (Gemini, OpenAI, or offline local reasoning).

3. **Phase 3: Guarded Remediation Engine**:
   - Mandatory `-WhatIf` / `-DryRun` mode previewing exact PowerShell execution.
   - Automatic generation of inverse timestamped rollback scripts (`Rollback-<timestamp>.ps1`).
   - Human-in-the-loop confirmation requirement and immutable audit log (`audit_log.jsonl`).

---

## Directory Architecture

```
ad-ai-agent/
├── collector/
│   ├── Get-ADAgentDiscovery.ps1   # Phase 1: AD Topology Baseline Collector
│   └── Get-ADLiveTelemetry.ps1    # Phase 2: Live DC Diagnostics Collector
├── engine/
│   ├── __init__.py
│   ├── ad_agent.py               # Core AI Orchestrator & LLM interface
│   ├── diagnostic_rules.py       # Heuristic diagnostic checkers
│   └── llm_tools.py              # LLM tool specs & KB search
├── remediation/
│   ├── Invoke-ADAgentAction.ps1  # Safe Execution & -WhatIf runner
│   └── New-ADRollbackScript.ps1  # Rollback script generator
├── schema/
│   └── ad_graph_schema.json      # Knowledge Base JSON Schema
├── samples/
│   ├── mock_kb.json              # Sample AD Knowledge Base
│   └── mock_telemetry.json       # Sample Live Telemetry
├── tests/
│   └── test_agent_engine.py      # Engine Unit & Integration Test Suite
├── cli.py                        # Unified Agent Command Line Tool
└── requirements.txt              # Python Dependencies
```

---

## Quick Start & Usage

### 1. Requirements & Setup

- Windows PowerShell 5.1 / PowerShell 7+ with `ActiveDirectory` module installed.
- Python 3.9+

```bash
cd ad-ai-agent
pip install -r requirements.txt
```

### 2. Discover AD Environment (Phase 1)

Run the discovery collector on a domain-joined management machine:

```powershell
powershell -ExecutionPolicy Bypass -File .\collector\Get-ADAgentDiscovery.ps1 -OutputPath .\ad_knowledge_base.json
```

Or via CLI:
```bash
python cli.py discover
```

### 3. Gather Live Telemetry (Phase 2)

```powershell
powershell -ExecutionPolicy Bypass -File .\collector\Get-ADLiveTelemetry.ps1 -OutputPath .\ad_live_telemetry.json
```

Or via CLI:
```bash
python cli.py telemetry
```

### 4. Run Diagnostic Audit

```bash
python cli.py audit --kb samples/mock_kb.json --telemetry samples/mock_telemetry.json
```

### 5. Ask Troubleshooting Questions

Set your `GEMINI_API_KEY` or `OPENAI_API_KEY` environment variable (optional; offline reasoning is used if omitted):

```bash
python cli.py ask "Why is DC02 failing replication?" --kb samples/mock_kb.json --telemetry samples/mock_telemetry.json
```

### 6. Create & Execute Safe Remediation Plan (Phase 3)

Generate a plan JSON:
```bash
python cli.py plan --title "Fix Unassigned Subnet" --target "Subnet-192.168.99.0/24" --cmdlet "Set-ADReplicationSubnet -Identity '192.168.99.0/24' -Site 'Branch-Office'" --rollback "Set-ADReplicationSubnet -Identity '192.168.99.0/24' -Site \$null" --risk MEDIUM
```

Preview in Dry-Run mode:
```powershell
powershell -ExecutionPolicy Bypass -File .\remediation\Invoke-ADAgentAction.ps1 -PlanJsonPath .\remediation_plan.json -DryRun
```

Execute Live (requires explicit confirmation):
```powershell
powershell -ExecutionPolicy Bypass -File .\remediation\Invoke-ADAgentAction.ps1 -PlanJsonPath .\remediation_plan.json -DryRun:$false
```

---

## Security & Compliance Guardrails

- **Read-Only Discovery**: The discovery collector reads directory information over standard LDAP/ADWS. No modifications are made.
- **Audit Ledger**: All dry-run previews and live actions append structured JSON logs to `audit_log.jsonl`.
- **Zero Autonomous Execution**: Direct modification of AD objects requires human confirmation.
