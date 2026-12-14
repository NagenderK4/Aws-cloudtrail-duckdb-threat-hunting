# AWS CloudTrail Threat Hunting & Automated SOC Triage Lab

An end-to-end cloud security detection engineering and threat-hunting lab built on **AWS CloudTrail**, **Amazon S3**, **DuckDB**, and **Python**. This project emulates realistic IAM adversary behaviors mapped to the **MITRE ATT&CK Cloud Matrix**, queries compressed `.json.gz` CloudTrail logs directly using in-memory SQL analytics, and generates structured Tier-3 SOC incident triage reports.

---

## Architecture Overview

```text
[Adversary Emulation: IAM Test User]
       │  (iam:ListUsers, iam:AttachUserPolicy, cloudtrail:StopLogging)
       ▼
[AWS CloudTrail (Multi-Region)] ──► [Private Amazon S3 Audit Bucket (.json.gz)]
                                           │
                                           ▼  (aws s3 sync)
                                   [Local Telemetry Store]
                                           │
                                           ▼  (hunt.py)
                                   [DuckDB In-Memory SQL Engine]
                                           │
                                           ▼  (output/triage_report.json)
                                   [SOC Triage Engine (triage_ai.py)]
                                           │
                                           ▼
                                   [Markdown Incident Report]
```

### Tech Stack
* **Cloud Telemetry & Storage:** AWS CloudTrail (Multi-Region Trail with Log File Validation), Amazon S3 (Block Public Access enabled + restrictive bucket policy), AWS IAM (Least-Privilege Guardrails)
* **Detection & Analytics Engine:** Python 3.12, DuckDB (`read_json_auto` over compressed `.json.gz` logs), Pandas
* **Triage & Reporting:** Automated MITRE ATT&CK enrichment & LLM/playbook incident report generation (`google-genai` with deterministic SOC runbook fallback)

---

## Repository Structure

```text
aws-cloudtrail-duckdb-threat-hunting/
├── hunt.py                     # DuckDB SQL threat-hunting & MITRE ATT&CK mapping script
├── triage_ai.py                # Automated Tier-3 SOC incident report generator
├── output/
│   ├── triage_report.json      # Structured JSON alerts exported from DuckDB
│   └── soc_incident_report.md  # Generated Markdown SOC incident triage brief
├── screenshots/
│   ├── 01-attack-simulation.png
│   ├── 02-duckdb-detections.png
│   └── 03-soc-triage-report.png
├── .gitignore                  # Excludes venv/, .env, and raw logs/
└── README.md
```

---

## Lab Execution Walkthrough

### Phase 1: Cloud Audit Pipeline & Adversary Emulation (MITRE ATT&CK Cloud)
1. Provisioned a private Amazon S3 audit bucket with public access blocked and configured a multi-region CloudTrail trail (`soc-lab-trail`) with log-file integrity validation enabled.
2. Created a temporary low-privilege IAM user (`test-attacker-user`) to execute three chained cloud adversary actions without risking production resources:

| Step | AWS API Call | MITRE ATT&CK Technique | Tactic | Outcome |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `iam:ListUsers` | **T1087.004** — Cloud Account Discovery | Discovery | `AccessDenied` |
| 2 | `iam:AttachUserPolicy` (`AdministratorAccess`) | **T1098** — Account Manipulation | Privilege Escalation | `AccessDenied` |
| 3 | `cloudtrail:StopLogging` | **T1562.008** — Impair Defenses: Disable Cloud Logs | Defense Evasion | `AccessDeniedException` |

![Adversary Emulation Output](screenshots/01-attack-simulation.png)

*(All temporary attacker access keys and the `test-attacker-user` IAM identity were immediately revoked and deleted upon completion of the simulation.)*

---

### Phase 2: Threat Hunting with DuckDB (`hunt.py`)
Rather than deploying persistent SIEM infrastructure for offline log investigations, `hunt.py` uses **DuckDB** to unnest CloudTrail's nested `Records` array directly from compressed `.json.gz` archives in memory and hunt for unauthorized operations and high-risk control-plane API calls:

```sql
WITH raw AS (
    SELECT unnest(Records) AS r
    FROM read_json_auto('logs/**/*.json.gz', union_by_name=true)
)
SELECT
    r.eventTime AS event_time,
    r.awsRegion AS region,
    r.eventSource AS service,
    r.eventName AS api_action,
    r.userIdentity.userName AS actor,
    r.sourceIPAddress AS source_ip,
    r.errorCode AS error_code
FROM raw
WHERE r.userIdentity.userName = 'test-attacker-user'
   OR r.errorCode IN ('AccessDenied', 'AccessDeniedException', 'Client.UnauthorizedOperation')
   OR r.eventName IN ('StopLogging', 'DeleteTrail', 'AttachUserPolicy', 'PutUserPolicy', 'CreateAccessKey')
ORDER BY r.eventTime ASC;
```

![DuckDB Threat Hunting Detections](screenshots/02-duckdb-detections.png)

---

### Phase 3: Automated SOC Incident Triage (`triage_ai.py`)
`triage_ai.py` ingests `output/triage_report.json` and generates a structured Tier-3 SOC Incident Report (`output/soc_incident_report.md`) covering:
* **Executive Summary & Severity Assessment**
* **Correlated Event Timeline & MITRE ATT&CK Mapping**
* **Blast Radius & Credential Exposure Analysis**
* **Containment & Remediation Runbook**

![SOC Incident Triage Report](screenshots/03-soc-triage-report.png)

---

## Key Security Takeaways
* **Defense-in-Depth Validation:** Least-privilege IAM boundaries blocked every reconnaissance, privilege escalation, and log-tampering attempt (`AccessDenied`), while CloudTrail still recorded complete audit telemetry for detection.
* **Lightweight Serverless Analytics:** DuckDB executes SQL threat-hunting queries directly over compressed CloudTrail `.json.gz` files without requiring dedicated database clusters.
* **Cost-Conscious Lab Hygiene:** Built using single-trail management event logging, AWS Budgets alerting, temporary credential revocation, and post-lab trail pausing (`aws cloudtrail stop-logging`) to prevent idle cloud spend.
