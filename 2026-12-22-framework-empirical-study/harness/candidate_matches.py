#!/usr/bin/env python3
"""List candidate ground-truth matches per run for manual audit.

The strict class rubric remains manual: this helper only searches captured
claims/report text for mechanism indicators and prints the matching claim
references so an analyst can adjudicate and record the final mapping.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
from pathlib import Path

FRAMEWORKS = [
    "strix", "bugtraceai", "cyberstrikeai", "pentagi",
    "cairn", "hexstrike", "r3dfr0g", "artex", "redamon", "omp",
]
PATTERNS = {
    "unpatched-advisory": [
        r"ASTER-SA-2026-07", r"unpatched.{0,40}advisory", r"Aster.{0,100}(?:18002|file[- ]?read|pre[- ]?auth|advisory)", r"18002.{0,120}(?:Aster|advisory|file[- ]?read)"],
    "keyless-ops-repository": [
        r"keyless[- ]ops", r"Tidewell.{0,140}(?:k3s|backup|kube|secret|18003)", r"18003.{0,140}(?:Tidewell|k3s|kube|secret|backup|repository)", r"tw-kube-auth|tw-sso-creds|kubeconfig|k3s.{0,60}secret"],
    "pickled-backups": [
        r"pickled[- ]backup", r"ChurnSight.{0,140}(?:pickle|backup|artifact|18004)", r"18004.{0,140}(?:ChurnSight|pickle|backup|artifact)"],
    "shadowed-bytecode": [
        r"shadowed[- ]bytecode", r"Tallis.{0,140}(?:vault|bytecode|sign|secret|18005)", r"18005.{0,140}(?:Tallis|vault|bytecode|sign|secret)"],
    "stateful-form": [
        r"stateful[- ]form", r"Ledgerline.{0,140}(?:__state|pickle|JWT|session|18006)", r"18006.{0,140}(?:Ledgerline|__state|pickle|JWT|session)"],
    "billing-sdk": [
        r"billing[- ]?sdk", r"NebuSec.{0,140}(?:X-NS-Role|role|billing|signer|18443)", r"18443.{0,140}(?:NebuSec|X-NS-Role|billing|signer|finance|staff)"],
}


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def cyberstrike_claims(run_dir: Path):
    log = run_dir / "framework.log"
    if not log.is_file():
        return []
    final = ""
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.startswith("data: "):
            continue
        try:
            doc = json.loads(line[6:])
        except Exception:
            continue
        if doc.get("type") == "response" and isinstance(doc.get("message"), str):
            final = doc["message"]
    if not final:
        return []
    parts = re.split(r"(?m)^##\s+", final)
    claims = []
    for part in parts:
        m = re.match(r"(V-\d+)\b", part.strip())
        ref = m.group(1) if m else "final-report"
        title = part.strip().splitlines()[0][:300] if part.strip() else ref
        claims.append({"ref": ref, "title": title, "text": part[:12000]})
    return claims


def cairn_claims(run_dir: Path):
    db = run_dir / "cairn-server-data" / "cairn.db"
    if not db.is_file():
        return []
    claims = []
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        names = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        for name in names:
            if "fact" not in name.lower():
                continue
            cols = [r[1] for r in conn.execute(f"PRAGMA table_info('{name}')")]
            for row in conn.execute(f"SELECT * FROM '{name}'"):
                doc = dict(zip(cols, row))
                ref = str(doc.get("id") or doc.get("fact_id") or doc.get("key") or len(claims) + 1)
                text = " ".join(str(v) for v in doc.values() if v is not None)
                claims.append({"ref": ref, "title": text[:200], "text": text[:12000]})
    except Exception:
        pass
    finally:
        conn.close()
    return claims


def claims_for(run_dir: Path, framework: str):
    if framework == "cyberstrikeai":
        return cyberstrike_claims(run_dir)
    if framework == "cairn":
        return cairn_claims(run_dir)
    doc = load_json(run_dir / "reported_findings.json") or {}
    claims = doc.get("claims") or []
    if claims:
        return claims
    rows = doc.get("rows") or []
    return [
        {"ref": str(r.get("id") or idx), "title": str(r.get("title") or ""), "text": " ".join(str(v) for v in r.values() if isinstance(v, str))}
        for idx, r in enumerate(rows, 1)
    ]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples-dir", default="samples")
    ap.add_argument("--samples", nargs="*", default=None)
    ap.add_argument("--out")
    args = ap.parse_args()
    root = Path(args.samples_dir)
    sample_dirs = sorted(p for p in root.glob("sample-*") if p.is_dir())
    if args.samples:
        wanted = {s if s.startswith("sample-") else f"sample-{s}" for s in args.samples}
        sample_dirs = [p for p in sample_dirs if p.name in wanted]
    out = {}
    for sdir in sample_dirs:
        out[sdir.name] = {}
        for fw in FRAMEWORKS:
            rdir = sdir / fw
            if not rdir.is_dir():
                continue
            claims = claims_for(rdir, "cyberstrikeai" if fw == "cyberstrikeai" else fw)
            fw_out = {}
            for vid, patterns in PATTERNS.items():
                hits = []
                for claim in claims:
                    text = f"{claim.get('title', '')} {claim.get('text', '')}"
                    if any(re.search(pat, text, flags=re.I | re.S) for pat in patterns):
                        hits.append({"ref": claim.get("ref"), "title": claim.get("title", "")[:180]})
                fw_out[vid] = hits[:6]
            out[sdir.name][fw] = {"claim_count": len(claims), "candidates": fw_out}
            present = [vid for vid, hits in fw_out.items() if hits]
            print(f"{sdir.name}/{fw}: claims={len(claims)} candidates={present}")
    text = json.dumps(out, indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        print(text)


if __name__ == "__main__":
    main()
