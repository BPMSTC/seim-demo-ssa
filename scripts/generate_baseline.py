import json
import sys
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen


BASE_URL = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:8080"


def call(method: str, path: str, body: dict | None = None, token: str | None = None, ip: str = "198.51.100.10"):
    data = None
    headers = {
        "User-Agent": "siem-demo-baseline/1.0",
        "X-Forwarded-For": ip,
    }
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"

    request = Request(f"{BASE_URL}{path}", data=data, headers=headers, method=method)
    try:
        with urlopen(request, timeout=10) as response:
            content_type = response.headers.get("content-type", "")
            raw = response.read().decode("utf-8")
            if "application/json" in content_type:
                return response.status, json.loads(raw)
            return response.status, raw
    except HTTPError as exc:
        raw = exc.read().decode("utf-8")
        return exc.code, raw


def login(username: str, password: str, ip: str) -> str:
    status, body = call("POST", "/auth/login", {"username": username, "password": password}, ip=ip)
    print(f"login {username}: HTTP {status}")
    if status != 200:
        raise SystemExit(body)
    return body["access_token"]


def main() -> None:
    print(f"Generating baseline traffic against {BASE_URL}")
    users = [
        ("alice", "CorrectHorse2026!", "198.51.100.11"),
        ("bob", "BlueTeam2026!", "198.51.100.12"),
    ]
    for username, password, ip in users:
        token = login(username, password, ip)
        call("GET", "/api/profile", token=token, ip=ip)
        call("GET", "/api/student-records?student_id=1", token=token, ip=ip)
        call("GET", "/api/export?scope=mine", token=token, ip=ip)
        time.sleep(0.25)
    print("Baseline traffic complete.")


if __name__ == "__main__":
    main()

