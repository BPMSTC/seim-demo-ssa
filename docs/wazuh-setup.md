# Wazuh Setup

This project keeps Wazuh separate from the vulnerable app so the class can focus on logs and detections first. The recommended setup is the repeatable PowerShell script below, which uses the official Wazuh Docker deployment and mounts this project's `logs` directory into the Wazuh manager.

Official references:

- https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html
- https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/monitoring-log-files.html
- https://documentation.wazuh.com/current/user-manual/ruleset/decoders/json-decoder.html
- https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html

## Fast Setup

From the project root:

```powershell
.\scripts\setup_wazuh.ps1
```

The script will:

- Start the vulnerable demo app through Docker Compose.
- Reset runtime logs by default so each lab run is clean.
- Clone the official Wazuh Docker deployment into `external/wazuh-docker`.
- Generate Wazuh self-signed certificates if needed.
- Create a `docker-compose.override.yml` for Wazuh.
- Mount this project's logs into the Wazuh manager at `/demo-logs`.
- Mount `wazuh/local_rules.xml` into the Wazuh manager.
- Start the Wazuh single-node stack.
- Wait for Wazuh analysis and log collection services.
- Generate baseline and attack traffic.

To preserve existing logs instead:

```powershell
.\scripts\setup_wazuh.ps1 -KeepLogs
```

Open:

```text
https://localhost/
```

Login:

```text
admin / SecretPassword
```

The first Wazuh startup can take several minutes. The browser will likely show a self-signed certificate warning.

To stop only Wazuh:

```powershell
.\scripts\stop_wazuh.ps1
```

## Manual Setup

Use this section if you want to explain each moving part to students or troubleshoot the scripted setup.

## Step 1: Start This Demo App

From the project root:

```powershell
docker compose up --build -d
python scripts/generate_baseline.py
python scripts/run_attack.py
```

Confirm logs exist:

```powershell
Get-ChildItem logs/app, logs/nginx
```

## Step 2: Install Wazuh Docker

Follow the current Wazuh Docker instructions. The basic flow is:

```powershell
mkdir external
git clone https://github.com/wazuh/wazuh-docker.git external/wazuh-docker
cd external/wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```

Check the official documentation for the currently recommended branch or release tag before using this in a graded lab.

The Wazuh dashboard is normally available at:

```text
https://localhost
```

Default demo credentials in the Wazuh Docker documentation are usually:

```text
admin / SecretPassword
```

Change these credentials if the lab will run beyond a local classroom machine.

## Step 3: Mount Demo Logs Into Wazuh Manager

Edit the Wazuh single-node `docker-compose.yml`. Under the Wazuh manager service, add a read-only bind mount for this project's logs directory.

Example on Windows:

```yaml
volumes:
  - "C:/Users/Brent/Documents/New project/logs:/demo-logs:ro"
```

Example on Linux or macOS:

```yaml
volumes:
  - "/absolute/path/to/siem-secure-app-demo/logs:/demo-logs:ro"
```

Restart Wazuh after editing the compose file.

```powershell
docker compose up -d
```

## Step 4: Configure Wazuh Log Collection

Merge the two `localfile` entries from `wazuh/ossec-localfile-snippet.xml` into the main `<ossec_config>` element on the Wazuh manager.

The snippet monitors:

- `/demo-logs/app/security.log`
- `/demo-logs/nginx/access.log`

The app logs and Nginx access logs are JSON, so the Wazuh JSON decoder can extract fields such as `demo_event_type`, `src_ip`, `username`, `severity`, and `request_id`.

## Step 5: Add Starter Rules

Copy `wazuh/local_rules.xml` into the Wazuh manager rules directory.

Typical container command:

```powershell
docker cp wazuh/local_rules.xml <wazuh-manager-container>:/var/ossec/etc/rules/local_rules.xml
```

Find the manager container name:

```powershell
docker ps --format "table {{.Names}}\t{{.Image}}"
```

Restart the Wazuh manager after rule changes.

```powershell
docker restart <wazuh-manager-container>
```

## Step 6: Test Rules Before Class

Use Wazuh logtest inside the manager container:

```powershell
docker exec -it <wazuh-manager-container> /var/ossec/bin/wazuh-logtest
```

Paste sample events from:

```text
wazuh/logtest-samples.jsonl
```

Expected starter alerts:

- Credential stuffing pattern
- SQL injection pattern
- Bulk record access
- Unauthorized export
- Admin role change

## Step 7: Dashboard Exercise

In Wazuh Dashboard, have students search for:

```text
demo_event_type:auth.login_failure
demo_event_type:app.input.sqli_pattern
demo_event_type:data.export
demo_event_type:admin.role_change
src_ip:203.0.113.50
```

Then ask them to build an incident timeline using both the app security events and proxy access logs.
