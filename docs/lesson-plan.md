# Instructor Lesson Plan

## Audience

This lab is designed for mixed teams:

- Developers focus on logging, secure implementation, and remediation.
- Cybersecurity specialists focus on detection, triage, investigation, and reporting.

## Recommended Timing

Use a 2.5 to 3 hour class block.

| Phase | Time | Activity |
| --- | ---: | --- |
| 1 | 15 min | Explain the app, logs, SIEM objective, and safety boundaries |
| 2 | 20 min | Run baseline traffic and inspect normal logs |
| 3 | 25 min | Run the attack scenario and identify high-signal events |
| 4 | 35 min | Build the incident timeline |
| 5 | 35 min | Create or tune Wazuh detection rules |
| 6 | 30 min | Developer remediation discussion or patch exercise |
| 7 | 20 min | Team incident report and debrief |

## Instructor Setup

1. Start the app stack.

   ```powershell
   docker compose up --build -d
   ```

2. Confirm the app responds.

   ```powershell
   Invoke-WebRequest http://localhost:8080/health
   ```

3. Generate baseline traffic.

   ```powershell
   python scripts/generate_baseline.py
   ```

4. Generate attack traffic.

   ```powershell
   python scripts/run_attack.py
   ```

5. Summarize logs.

   ```powershell
   python scripts/summarize_events.py
   ```

6. Optional: connect logs to Wazuh with `docs/wazuh-setup.md`.

## Scenario Narrative

The fictional organization runs a student services API. Normal users can log in, view profiles, look up student records, and export their own records. The application has two intentional flaws:

- A student record lookup endpoint builds a SQL query using raw user input.
- A data export endpoint allows non-admin users to request `scope=all`.

The attacker uses credential stuffing, compromises a weak student account, probes for SQL injection, performs a bulk export, and later compromises an admin account.

## Team Roles

Assign teams of two to four students.

Developer responsibilities:

- Identify what the app logs well and poorly.
- Find the vulnerable code path.
- Propose or implement remediation.
- Add or improve security telemetry.

Cybersecurity responsibilities:

- Identify suspicious event sequences.
- Build a timeline.
- Write or tune detection rules.
- Prepare a short incident report.

Shared responsibilities:

- Explain root cause.
- Decide whether the attack succeeded.
- Recommend detection and prevention improvements.

## Debrief Questions

Use these after teams present:

1. Which event first indicated malicious behavior?
2. Which event confirmed account compromise?
3. Which event confirmed impact?
4. Which useful fields made investigation easier?
5. Which missing fields slowed the investigation?
6. Which alerts would be noisy in production?
7. Which issue should developers fix first?
8. Which detection should analysts tune first?

## Expected Findings

Students should find:

- Repeated `auth.login_failure` events from `203.0.113.50`.
- Successful logins from the same source after failures.
- `app.input.sqli_pattern` for the `student_id` parameter.
- `data.bulk_record_access` after SQL injection returns many rows.
- `data.export` with `authorization_gap=true`.
- `authz.denied` when a non-admin attempts admin access.
- `admin.role_change` from the compromised admin account.

