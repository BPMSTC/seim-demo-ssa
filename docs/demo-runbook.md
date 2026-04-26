# Demo Runbook

Use this when you need to run the complete demo in class.

## Start Everything

From the project root:

```powershell
.\scripts\setup_wazuh.ps1
```

This starts the vulnerable app, starts Wazuh, waits for Wazuh log collection, resets the demo logs, and generates one clean baseline-plus-attack data set.

## URLs

Demo app:

```text
http://127.0.0.1:8080/
```

Wazuh dashboard:

```text
https://localhost/
```

Wazuh login:

```text
admin / SecretPassword
```

The dashboard uses a self-signed certificate in this local lab. The instructor must manually accept the browser warning.

## Confirm The Data

Summarize app-side logs:

```powershell
python scripts\summarize_events.py
```

Confirm Wazuh indexed the custom alerts:

```powershell
$body = @{
  size = 0
  query = @{
    terms = @{
      "rule.id" = @("100111","100130","100140","100150","100160","100170","100210")
    }
  }
} | ConvertTo-Json -Depth 6

$auth = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("admin:SecretPassword"))
Invoke-RestMethod `
  -Uri "https://localhost:9200/wazuh-alerts-*/_search" `
  -Method Post `
  -Headers @{ Authorization = "Basic $auth" } `
  -ContentType "application/json" `
  -Body $body `
  -SkipCertificateCheck
```

Expected result: `hits.total.value` should be greater than `0`.

## Dashboard Searches

In Wazuh Dashboard, search for:

```text
rule.id:100111
rule.id:100130
rule.id:100140
rule.id:100150
rule.id:100170
data.src_ip:203.0.113.50
data.demo_event_type:app.input.sqli_pattern
data.demo_event_type:data.export
```

## What Students Should Find

- Credential stuffing from `203.0.113.50`
- Compromise of `chris`
- SQL injection attempt against `student_id`
- Bulk record access
- Unauthorized full export
- Compromise of `professor`
- Admin role change assigning `bob` as admin

## Stop Wazuh

```powershell
.\scripts\stop_wazuh.ps1
```

Stop the vulnerable app:

```powershell
docker compose down
```

