#!/usr/bin/env python3
"""Capture RedAmon project export for the empirical study (runs on host)."""
import json
import os
import sys
import zipfile

import requests


def main():
    run_dir = sys.argv[1]
    events_path = os.path.join(run_dir, "redamon-events.jsonl")
    project_id = ""
    if os.path.exists(events_path):
        with open(events_path, encoding="utf-8", errors="replace") as f:
            for line in f:
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                if rec.get("event") == "project_ready" and rec.get("project_id"):
                    project_id = rec["project_id"]
                    break

    session = requests.Session()
    base = "http://127.0.0.1:3000"
    admin_email = os.environ.get("REDAMON_ADMIN_EMAIL", "bench@redamon.local")
    admin_password = os.environ.get("REDAMON_ADMIN_PASSWORD")
    if not admin_password:
        print("redamon capture: REDAMON_ADMIN_PASSWORD env var is required", file=sys.stderr)
        return 1
    r = session.post(
        f"{base}/api/auth/login",
        json={"email": admin_email, "password": admin_password},
        timeout=30,
    )
    if r.status_code != 200:
        print(f"redamon capture: login failed {r.status_code}", file=sys.stderr)
        return 1
    if not project_id:
        pr = session.get(f"{base}/api/projects", timeout=30)
        if pr.status_code == 200:
            rows = pr.json()
            if isinstance(rows, list):
                candidates = [p for p in rows if str(p.get("name", "")).startswith("bench-redamon-")]
                if candidates:
                    candidates.sort(key=lambda p: p.get("createdAt", ""))
                    project_id = candidates[-1].get("id", "")
    if not project_id:
        print("redamon capture: no project id found", file=sys.stderr)
        return 1

    zr = session.get(f"{base}/api/projects/{project_id}/export", timeout=180)
    if zr.status_code != 200:
        print(f"redamon capture: export failed {zr.status_code} {zr.text[:300]}", file=sys.stderr)
        return 1
    zip_path = os.path.join(run_dir, "redamon-export.zip")
    with open(zip_path, "wb") as f:
        f.write(zr.content)
    out_dir = os.path.join(run_dir, "redamon-export")
    os.makedirs(out_dir, exist_ok=True)
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.infolist():
            name = member.filename
            if name.startswith("/") or ".." in name.split("/"):
                continue
            zf.extract(member, out_dir)
    meta_path = os.path.join(run_dir, "redamon-capture.json")
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump({"project_id": project_id, "export_zip": zip_path, "export_dir": out_dir}, f, indent=2)
        f.write("\n")
    print(f"redamon capture: project {project_id} -> {zip_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
