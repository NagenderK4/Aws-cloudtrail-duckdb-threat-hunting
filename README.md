# AWS CloudTrail Threat Hunting & Automated SOC Triage Lab

An end-to-end cloud detection engineering and threat-hunting lab built on **AWS CloudTrail**, **Amazon S3**, **DuckDB**, and **Python**. This project emulates a multi-stage IAM intrusion mapped to the **MITRE ATT&CK Cloud Matrix**, runs time-windowed behavioral SQL queries directly over compressed `.json.gz` CloudTrail logs using DuckDB, and generates a structured SOC incident triage report.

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
                                   [DuckDB Behavioral SQL Engine]
                                           │
                                           ▼  (output/triage_report.json)
                                   [SOC Triage Generator (triage_ai.py)]
                                           │
                                           ▼
                                   [Markdown Incident Report (Human-Verified)]
```

### Tech Stack
* **Cloud Telemetry & Hardening:** AWS CloudTrail (Multi-Region Trail with Log File Validation), Amazon S3 (Block Public Access enabled + restrictive bucket policy), AWS IAM (Least-Privilege Guardrails — implicit deny with no policy granting unauthorized IAM or CloudTrail actions)
* **Detection & Analytics Engine:** Python 3.12, DuckDB (`read_json_auto` with SQL window functions over `.json.gz` archives), Pandas
* **Triage & Reporting:** Automated MITRE ATT&CK enrichment and deterministic SOC playbook / Gemini API report generator (`triage_ai.py`)

---

## Repository Structure

```text
aws-cloudtrail-duckdb-threat-hunting/
├── hunt.py                     # DuckDB behavioral SQL threat-hunting & MITRE mapping script
├── triage_ai.py                # Automated SOC incident triage report generator
├── output/
│   ├── triage_report.json      # Sanitized JSON detections exported from DuckDB
│   └── soc_incident_report.md  # Generated Markdown SOC incident triage report
├── screenshots/
│   ├── 01-attack-simulation.png
│   ├── 02-duckdb-detections.png
│   └── 03-soc-triage-report.jpg
├── .gitignore                  # Excludes venv/, .env, and raw logs/
└── README.md
```

---

## Findings Summary (Simulated Intrusion Chain & Triage)

On **2026-12-14**, the simulated attacker principal (`arn:aws:iam::************:user/test-attacker-user`) executed a three-step reconnaissance, privilege escalation, and defense evasion sequence over **2 seconds** (`17:00:38-05:00` to `17:00:40-05:00`, equivalent to `22:00:38Z`–`22:00:40Z` UTC):

| Event Timestamp | Actor ARN | AWS API Call | Error Code / Outcome | MITRE ATT&CK Technique |
| :--- | :--- | :--- | :--- | :--- |
| `2026-12-14 17:00:38-05:00` | `arn:aws:iam::************:user/test-attacker-user` | `iam:ListUsers` | `AccessDenied` | **T1087.004** — Cloud Account Discovery |
| `2026-12-14 17:00:39-05:00` | `arn:aws:iam::************:user/test-attacker-user` | `iam:AttachUserPolicy` | `AccessDenied` | **T1098.003** — Additional Cloud Roles |
| `2026-12-14 17:00:40-05:00` | `arn:aws:iam::************:user/test-attacker-user` | `cloudtrail:StopLogging` | `AccessDeniedException` | **T1562.008** — Disable or Modify Cloud Logs |

* **Also Flagged (Benign Administrative Activity):** `hunt.py` also detected a successful `cloudtrail:StopLogging` call by `arn:aws:iam::************:user/Soc-lab-admin` during post-lab teardown; this alert was triaged and verified as intended against authorized administrative activity.

---

## Lab Execution Walkthrough

### Phase 1: Cloud Audit Pipeline & Adversary Emulation
1. Provisioned a private Amazon S3 audit bucket with Block Public Access enabled and an explicit CloudTrail service bucket policy.
2. Configured a multi-region CloudTrail trail (`soc-lab-trail`) with SHA-256 log-file integrity validation enabled.
3. Provisioned a temporary unprivileged IAM identity (`test-attacker-user`) with no attached permissions (relying on AWS IAM implicit deny) to execute the three chained API calls, then immediately revoked its access key and deleted the user.

![Adversary Emulation Output](screenshots/01-attack-simulation.png)

---

### Phase 2: Behavioral Threat Hunting with DuckDB (`hunt.py`)
Rather than hardcoding a single username (which misses AWS root activity and assumed IAM roles), `hunt.py` aggregates activity by **`userIdentity.arn`** using a 5-minute rolling SQL window. Once any principal reaches **3 or more `AccessDenied` errors within 5 minutes**, the `flagged` CTE surfaces that actor's full event sequence alongside any control-plane `StopLogging` or `DeleteTrail` attempts:

```sql
WITH raw AS (
    SELECT unnest(Records) AS r
    FROM read_json_auto('logs/**/*.json.gz', union_by_name=true)
),
parsed AS (
    SELECT
        TRY_CAST(r.eventTime AS TIMESTAMP) AS event_ts,
        r.eventTime AS event_time,
        r.awsRegion AS region,
        r.eventSource AS service,
        r.eventName AS api_action,
        COALESCE(r.userIdentity.arn, r.userIdentity.principalId, 'Unknown') AS actor_arn,
        r.sourceIPAddress AS source_ip,
        r.errorCode AS error_code
    FROM raw
),
windowed AS (
    SELECT
        *,
        COUNT(CASE WHEN error_code IN ('AccessDenied', 'AccessDeniedException', 'Client.UnauthorizedOperation') THEN 1 END)
            OVER (
                PARTITION BY actor_arn
                ORDER BY event_ts
                RANGE BETWEEN INTERVAL 5 MINUTES PRECEDING AND CURRENT ROW
            ) AS denied_count_5m
    FROM parsed
),
flagged AS (
    SELECT DISTINCT actor_arn
    FROM windowed
    WHERE denied_count_5m >= 3
)
SELECT
    event_time,
    region,
    service,
    api_action,
    actor_arn,
    source_ip,
    error_code,
    denied_count_5m
FROM windowed
WHERE actor_arn IN (SELECT actor_arn FROM flagged)
   OR api_action IN ('StopLogging', 'DeleteTrail')
ORDER BY event_ts ASC;
```

![DuckDB Threat Hunting Detections](screenshots/02-duckdb-detections.png)

---

### Phase 3: Automated SOC Incident Triage & Analyst Review (`triage_ai.py`)
`triage_ai.py` consumes `output/triage_report.json` and generates a structured Markdown incident report (`output/soc_incident_report.md`):
* **Report Generation & Sanitization:** In the documented run, the report was produced by the **Deterministic SOC Playbook Generator** in `triage_ai.py`. Before saving `output/triage_report.json` or calling any optional LLM API (`GEMINI_API_KEY`), `hunt.py` masks 12-digit AWS account IDs as `************` and replaces public IP addresses with a documentation placeholder (`203.0.113.42`).
* **Human-in-the-Loop Verification:** Because automated and LLM-generated triage summaries can misinterpret benign administrative actions or misstate alert details, the generated report was manually reviewed against the underlying CloudTrail records before finalization.

![SOC Incident Triage Report](screenshots/03-soc-triage-report.jpg)

---

## How to Run Locally

```bash
# 1. Create and activate a virtual environment
python -m venv venv
source venv/bin/activate  # Windows PowerShell: .\venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install duckdb pandas boto3 python-dotenv google-genai

# 3. Sync CloudTrail .json.gz logs into ./logs and run behavioral detection
aws s3 sync s3://<YOUR-AUDIT-BUCKET>/AWSLogs/<ACCOUNT-ID>/CloudTrail/ ./logs
python hunt.py

# 4. Generate the sanitized Markdown SOC incident triage report
python triage_ai.py
```

---

## GRC & Compliance Mapping (NIST SP 800-53 Rev. 5)
The telemetry controls implemented in this lab directly support the **Audit and Accountability (AU)** control family in **NIST SP 800-53 Rev. 5**:
* **AU-2 (Event Logging) & AU-3 (Content of Audit Records):** Multi-region CloudTrail captures timestamp, principal ARN, source IP, target resource, and `AccessDenied` error codes for all IAM and CloudTrail control-plane actions.
* **AU-6 (Audit Record Review, Analysis, and Reporting):** DuckDB behavioral queries correlate suspicious API bursts and export structured triage reports for analyst review.
* **AU-9 (Protection of Audit Information):** S3 Block Public Access, least-privilege IAM (no policy granting `cloudtrail:StopLogging`), and CloudTrail log-file digest validation protect audit trails against unauthorized modification or deletion.

---

## Current Limitations & Production Roadmap
* **Current Scope:** Monitors CloudTrail management events within a single AWS account using manual S3 log synchronization and batch DuckDB hunting rather than continuous streaming.
* **How to Productionize:**
  1. **Real-Time Alerting:** Create an **Amazon EventBridge** rule matching `StopLogging`, `DeleteTrail`, and `UpdateTrail` API calls to trigger immediate **Amazon SNS** alerts or **AWS Lambda** auto-remediation.
  2. **Managed Cloud Threat Detection:** Enable **Amazon GuardDuty** to continuously baseline IAM credential usage and detect anomalous API calls without maintaining custom regex/SQL rules.
  3. **Centralized Multi-Account Logging:** Aggregate CloudTrail organization trails across all member accounts into a dedicated, immutable Security Log Archive account with S3 Object Lock enabled.
