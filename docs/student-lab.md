# Student Lab

## Goal

Investigate a simulated attack against a vulnerable student services API. Your team must reconstruct what happened, decide what succeeded, and recommend both code and detection improvements.

## Part 1: Generate Normal Activity

Start the app if your instructor has not already started it.

```powershell
docker compose up --build -d
```

Generate normal traffic.

```powershell
python scripts/generate_baseline.py
```

Open the application security log.

```powershell
Get-Content logs/app/security.log -Tail 20
```

Answer:

1. What event types appear during normal activity?
2. Which fields would help an analyst investigate user activity?
3. Which fields should developers avoid logging?

## Part 2: Generate Attack Activity

Run the attack script.

```powershell
python scripts/run_attack.py
```

Summarize the application logs.

```powershell
python scripts/summarize_events.py
```

Answer:

1. Which source IP performed the suspicious activity?
2. Which account was compromised first?
3. Was an admin account compromised?
4. Did the attacker access more data than expected?

## Part 3: Build a Timeline

Use `logs/app/security.log` and `logs/nginx/access.log`.

Create a timeline with these columns:

| Time | Source IP | User | Event | Evidence | Impact |
| --- | --- | --- | --- | --- | --- |

Minimum timeline events:

- First failed login
- Successful login after failures
- First authorization denial
- First SQL injection indicator
- Bulk data access
- Unauthorized export
- Admin activity

## Part 4: Detection Engineering

Start with `wazuh/local_rules.xml` or write pseudocode if Wazuh is not running.

Create detections for:

1. Five failed logins from one IP within five minutes.
2. SQL injection pattern in the `student_id` parameter.
3. A non-admin data export where `authorization_gap=true`.
4. Admin role change.

For each detection, document:

- Alert name
- Log source
- Required fields
- Rule logic
- Severity
- Expected false positives
- How you would tune it

## Part 5: Developer Remediation

Review `app/main.py`.

Find and propose fixes for:

1. The SQL injection vulnerability in `/api/student-records`.
2. The authorization flaw in `/api/export?scope=all`.
3. Any missing security telemetry.
4. Any overly sensitive telemetry.

Recommended fixes:

- Replace string-built SQL with a parameterized query.
- Require admin role for full export.
- Preserve useful event context such as `request_id`, `src_ip`, `username`, `demo_event_type`, and `record_count`.
- Do not log passwords, bearer tokens, cookies, or raw secrets.

## Part 6: Incident Report

Prepare a short report:

```text
Title:
Summary:
Affected account(s):
Affected data:
Initial access:
Timeline:
Root cause:
Evidence:
Recommended code fixes:
Recommended detection fixes:
Residual risk:
```
