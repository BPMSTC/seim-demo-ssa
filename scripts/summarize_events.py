import json
from collections import Counter, defaultdict
from pathlib import Path


LOG_PATH = Path("logs/app/security.log")


def load_events():
    if not LOG_PATH.exists():
        raise SystemExit(f"No log file found at {LOG_PATH}. Run the app and traffic scripts first.")
    with LOG_PATH.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                yield json.loads(line)


def main() -> None:
    events = list(load_events())
    print(f"Loaded {len(events)} application security events from {LOG_PATH}")

    by_type = Counter(event.get("demo_event_type", event.get("event_type", "unknown")) for event in events)
    print("\nEvents by type:")
    for event_type, count in by_type.most_common():
        print(f"  {event_type}: {count}")

    by_ip = Counter(event.get("src_ip", "unknown") for event in events)
    print("\nEvents by source IP:")
    for src_ip, count in by_ip.most_common():
        print(f"  {src_ip}: {count}")

    high_value = [
        event
        for event in events
        if event.get("severity") in {"high", "critical"} or event.get("outcome") == "suspicious"
    ]
    print("\nHigh-signal events:")
    for event in high_value:
        username = event.get("username", "-")
        reason = event.get("reason", "")
        event_type = event.get("demo_event_type", event.get("event_type", "unknown"))
        print(f"  {event['timestamp']} {event_type} user={username} ip={event.get('src_ip')} {reason}")

    failures_by_ip = defaultdict(int)
    for event in events:
        if event.get("demo_event_type", event.get("event_type")) == "auth.login_failure":
            failures_by_ip[event.get("src_ip", "unknown")] += 1
    print("\nCredential stuffing candidates:")
    for src_ip, count in failures_by_ip.items():
        if count >= 5:
            print(f"  {src_ip}: {count} failed logins")


if __name__ == "__main__":
    main()
