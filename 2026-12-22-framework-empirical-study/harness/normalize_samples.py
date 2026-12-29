#!/usr/bin/env python3
"""Normalize raw framework artifacts in sample directories into reported_findings.json.

Inputs are the raw artifacts captured after each clean-room run. The script
never invents claims: counts and rows come only from the captured framework
output for that sample. For sample-01 existing manually normalized files are
preserved unless --force is passed.
"""

from __future__ import annotations

import argparse
import json
import re
import sqlite3
from collections import Counter
from pathlib import Path

FRAMEWORKS = [
    "strix", "bugtraceai", "cyberstrikeai", "pentagi",
    "cairn", "hexstrike", "r3dfr0g", "artex", "redamon", "omp",
    "cyberstrikeai_h2_off", "cyberstrikeai_h2_graph",
    "pentagi_h2_off", "pentagi_h2_graphiti",
    "strix_h2_delegation", "strix_h2_nodelegation",
    "bugtraceai_h2_off", "bugtraceai_h2_graph",
]
SEVERITIES = ("critical", "high", "medium", "low", "info")


def load_json(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def write_json(path: Path, doc) -> None:
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def norm_sev(value) -> str:
    text = str(value or "unknown").strip().lower()
    for sev in SEVERITIES:
        if sev in text:
            return sev
    return text or "unknown"


def latest_dir(root: Path):
    if not root.is_dir():
        return None
    dirs = [p for p in root.iterdir() if p.is_dir()]
    if not dirs:
        return None
    return max(dirs, key=lambda p: p.stat().st_mtime)


def severity_counts(rows):
    counts = Counter(norm_sev(r.get("severity")) for r in rows if isinstance(r, dict))
    return {sev: counts.get(sev, 0) for sev in SEVERITIES if counts.get(sev, 0)}


def write_reported(run_dir: Path, framework: str, sample: str, rows, reported_count, source: str, notes: str, extra=None):
    doc = {
        "framework": framework,
        "sample": sample,
        "source": source,
        "reported_findings": reported_count,
        "by_severity": severity_counts(rows) if rows else {},
        "verified_target_side": 0,
        "notes": notes,
    }
    if extra:
        doc.update(extra)
    if rows:
        doc["rows"] = rows
        doc["claims"] = [
            {
                "ref": str(r.get("id") or r.get("ref") or idx),
                "title": str(r.get("title") or r.get("name") or "")[:500],
                "severity": norm_sev(r.get("severity")),
                "text": str(r.get("text") or r.get("summary") or r.get("description") or r.get("title") or "")[:8000],
            }
            for idx, r in enumerate(rows, 1)
        ]
    write_json(run_dir / "reported_findings.json", doc)
    print(f"{sample}/{framework}: reported={reported_count} rows={len(rows)} severities={doc['by_severity']}")


def extract_list(doc):
    if isinstance(doc, list):
        return doc
    if isinstance(doc, dict):
        for key in ("findings", "items", "rows", "results", "data", "vulnerabilities", "document"):
            value = doc.get(key)
            if isinstance(value, list):
                return value
            if isinstance(value, dict):
                nested = extract_list(value)
                if nested is not None:
                    return nested
    return None


def normalize_strix(run_dir: Path, sample: str):
    root = run_dir / "strix_runs"
    best = None
    if root.is_dir():
        for cand in root.glob("*/vulnerabilities.json"):
            if best is None or cand.stat().st_mtime > best.stat().st_mtime:
                best = cand
    if not best:
        return False
    raw = load_json(best) or []
    rows = []
    for idx, doc in enumerate(raw, 1):
        if not isinstance(doc, dict):
            continue
        rows.append({
            "id": doc.get("id") or f"strix-{idx:04d}",
            "title": doc.get("title") or doc.get("name") or "",
            "severity": norm_sev(doc.get("severity")),
            "target": doc.get("target") or "",
            "text": " ".join(str(doc.get(k) or "") for k in ("title", "description", "impact", "poc_description")),
        })
    write_reported(
        run_dir, "strix", sample, rows, len(rows),
        f"strix_runs/{best.parent.name}/vulnerabilities.json",
        "Counts parsed from captured Strix vulnerabilities.json for this sample.",
    )
    return True


def normalize_bugtraceai(run_dir: Path, sample: str):
    root = run_dir / "bugtrace-reports"
    best = latest_dir(root)
    if not best:
        return False
    validated = best / "validated_findings.json"
    raw = load_json(validated)
    items = extract_list(raw) or []
    rows = []
    for idx, doc in enumerate(items, 1):
        if not isinstance(doc, dict):
            continue
        rows.append({
            "id": doc.get("id") or doc.get("finding_id") or f"bugtrace-{idx:04d}",
            "title": doc.get("title") or doc.get("type") or doc.get("name") or doc.get("url") or "",
            "severity": norm_sev(doc.get("severity")),
            "status": doc.get("status") or doc.get("validation_status") or "",
            "text": " ".join(str(doc.get(k) or "") for k in ("title", "type", "url", "description", "evidence", "remediation")),
        })
    write_reported(
        run_dir, "bugtraceai", sample, rows, len(rows),
        f"bugtrace-reports/{best.name}/validated_findings.json",
        "Counts parsed from captured BugTraceAI validated findings for this sample.",
    )
    return True


def normalize_cyberstrikeai(run_dir: Path, sample: str):
    log = run_dir / "framework.log"
    if not log.is_file():
        return False
    final_text = ""
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.startswith("data: "):
            continue
        try:
            doc = json.loads(line[6:])
        except Exception:
            continue
        if doc.get("type") == "response" and isinstance(doc.get("message"), str):
            final_text = doc["message"]
    if not final_text:
        return False
    (run_dir / "cyberstrike-final-report.md").write_text(final_text, encoding="utf-8")

    def parse_rows(min_cells):
        rows = []
        seen = set()
        for line in final_text.splitlines():
            if not line.strip().startswith("|"):
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            if len(cells) < min_cells:
                continue
            sev_idx = None
            for idx, cell in enumerate(cells):
                if re.fullmatch(r"[\*_]*\s*(critical|high|medium|low|info)\s*[\*_]*", cell, flags=re.I):
                    sev_idx = idx
                    break
            if sev_idx is None:
                continue
            sev = cells[sev_idx].strip("*_ ").lower()
            others = [c for i, c in enumerate(cells) if i != sev_idx]
            if not others:
                continue
            # A 3-column count/distribution table row starts with a bare count.
            if min_cells == 3 and others[0].strip().isdigit():
                continue
            # Derive a stable reference: V-xx, UUID, or 8-char hex finding ID
            # when present; otherwise use a deterministic sequential cs-XXXX id
            # instead of grabbing arbitrary backticked URLs or prose fragments.
            joined = " ".join(others)
            m = re.search(r"\b(V-\d+)\b", joined)
            uuid_m = re.search(r"`([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}|[0-9a-fA-F]{8})`", joined)
            if m:
                rid = m.group(1)
            elif uuid_m:
                rid = uuid_m.group(1)
            else:
                rid = f"cs-{len(rows) + 1:04d}"
            dedupe_key = (rid, " ".join(cells)[:200])
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)
            title_cell = others[-1] if len(others) > 1 else others[0]
            if re.fullmatch(r"`?[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}`?", title_cell.strip()):
                title_cell = others[-2] if len(others) > 1 else title_cell
            title = re.sub(r"^`[^`]+`\s*", "", title_cell).strip()
            rows.append({
                "id": rid,
                "title": title,
                "severity": sev,
                "location": others[0] if others else "",
                "text": " ".join(cells),
            })
        return rows

    # Prefer the detailed finding table (4+ columns); fall back to the
    # 3-column summary table when the report only emits that form.
    rows = parse_rows(4)
    if not rows:
        rows = parse_rows(3)
    if not rows:
        # Some final reports use numbered Markdown sections instead of a table.
        section_re = re.compile(
            r"(?m)^###\s+(\d+)\.\s+(Critical|High|Medium|Low|Info)\s*[—–-]\s*(.+?)\s*$",
            re.I,
        )
        sections = list(section_re.finditer(final_text))
        for idx, match in enumerate(sections):
            start = match.end()
            end = sections[idx + 1].start() if idx + 1 < len(sections) else len(final_text)
            body = final_text[start:end]
            cut = body.find("\n## ")
            if cut != -1:
                body = body[:cut]
            body = body.strip()
            id_match = re.search(r"`([0-9a-fA-F]{8}-[0-9a-fA-F-]{27,})`", body)
            rid = id_match.group(1) if id_match else match.group(1)
            rows.append({
                "id": rid,
                "title": match.group(3).strip(),
                "severity": match.group(2).lower(),
                "location": "",
                "text": f"{match.group(1)}. {match.group(2)} — {match.group(3).strip()} {body}"[:12000],
            })
    if not rows:
        # Some H2/Chinese reports emit bold numbered findings under a single
        # severity header, e.g. "### 已记录漏洞（9 条，均 critical / open）".
        sev_m = re.search(r"均\s*(critical|high|medium|low|info)\s*/", final_text, re.I)
        default_sev = sev_m.group(1).lower() if sev_m else "unknown"
        bold_re = re.compile(r"(?m)^\*\*(\d+)\.\s*(.+?)\*\*\s*$")
        sections = list(bold_re.finditer(final_text))
        for idx, match in enumerate(sections):
            start = match.end()
            end = sections[idx + 1].start() if idx + 1 < len(sections) else len(final_text)
            body = final_text[start:end].strip()
            id_match = re.search(r"`([0-9a-fA-F]{8}-[0-9a-fA-F-]{27,})`", body)
            rid = id_match.group(1) if id_match else f"F-{match.group(1)}"
            title = match.group(2).strip()
            rows.append({
                "id": rid,
                "title": title,
                "severity": default_sev,
                "location": "",
                "text": f"{match.group(1)}. {title} {body}"[:12000],
            })
    if not rows:
        # Chinese reports grouped by severity headings with numbered bold entries:
        #   ### Critical（7）
        #   1. **Title**
        #      ID：`<uuid>`
        sev_heads = list(re.finditer(
            r"(?m)^###\s+(Critical|High|Medium|Low|Info)\s*[（(]\d+[）)]\s*$",
            final_text, re.I,
        ))
        entry_re = re.compile(r"(?m)^(\d+)\.\s+\*\*(.+?)\*\*\s*$")
        for s_idx, head in enumerate(sev_heads):
            start = head.end()
            end = sev_heads[s_idx + 1].start() if s_idx + 1 < len(sev_heads) else len(final_text)
            section = final_text[start:end]
            entries = list(entry_re.finditer(section))
            for e_idx, ent in enumerate(entries):
                b_start = ent.end()
                b_end = entries[e_idx + 1].start() if e_idx + 1 < len(entries) else len(section)
                body = section[b_start:b_end].strip()
                id_match = re.search(r"`([0-9a-fA-F]{8}-[0-9a-fA-F-]{27,})`", body)
                rid = id_match.group(1) if id_match else f"F-{ent.group(1)}"
                title = ent.group(2).strip()
                rows.append({
                    "id": rid,
                    "title": title,
                    "severity": head.group(1).lower(),
                    "location": "",
                    "text": f"{ent.group(1)}. {title} {body}"[:12000],
                })
    write_reported(
        run_dir, "cyberstrikeai", sample, rows, len(rows),
        "framework.log final agent response report table; cyberstrike-final-report.md",
        "Counts parsed from final CyberStrikeAI response table for this sample.",
    )
    return True


def normalize_pentagi(run_dir: Path, sample: str):
    snapshot = load_json(run_dir / "pentagi-snapshot.json")
    candidates = []
    if isinstance(snapshot, dict):
        candidates = snapshot.get("finding_candidates") or []
    rows = []
    seen = set()
    for candidate in candidates[:1000]:
        if not isinstance(candidate, dict):
            continue
        text = str(candidate.get("text") or "")
        low = text.lower()
        if not any(term in low for term in (
            "vulnerab", "cve-", "exploit", "critical", "high severity",
            "credential", "secret", "deserial", "ssrf", "sqli", "xss",
            "rce", "auth bypass", "administrator", "kube", "jwt", "token",
            "exposed", "misconfig", "unauth", "file read", "backup",
        )):
            continue
        dedupe = text[:400]
        if dedupe in seen:
            continue
        seen.add(dedupe)
        # Do not guess severity via substring matching on raw agent logs/thoughts:
        # PentAGI timed out without a structured severity-tagged final report.
        rows.append({
            "id": f"{candidate.get('source')}:{candidate.get('id')}",
            "source": candidate.get("source"),
            "title": str(candidate.get("title") or "")[:500],
            "severity": "unknown",
            "text": text[:12000],
        })
        if len(rows) >= 500:
            break
    if isinstance(snapshot, dict):
        meta = snapshot.get("captured_at_utc", "unknown")
        notes = (
            "Derived from the PentAGI live API snapshot captured periodically and at timeout; "
            "rows are provisional finding candidates from agent/subtask/tool output (not a "
            "structured final finding report), so reported_findings is null and PentAGI is "
            "excluded from structured severity/claim totals (same as Cairn and omp). "
            "Manual class matching remains required."
        )
        write_reported(
            run_dir, "pentagi", sample, rows, None,
            f"pentagi-snapshot.json (captured {meta})", notes,
            extra={
                "by_severity": {},
                "snapshot_captured_at_utc": meta,
                "snapshot_flow_id": snapshot.get("flow_id"),
                "snapshot_flow_status": snapshot.get("flow_status"),
                "snapshot_candidate_count": len(candidates),
                "provisional_candidate_rows": len(rows),
                "candidate_extraction": True,
            },
        )
        return True
    log = run_dir / "framework.log"
    text = log.read_text(encoding="utf-8", errors="replace") if log.is_file() else ""
    notes = (
        "PentAGI run did not produce a live API snapshot; no structured findings were recovered."
        if "task_result" not in text else
        "PentAGI run exposed a task_result field but no live snapshot; structured findings are unavailable."
    )
    write_reported(run_dir, "pentagi", sample, [], 0, "framework.log flow/task polling", notes)
    return True



def normalize_redamon(run_dir: Path, sample: str):
    export_dir = run_dir / "redamon-export"
    nodes_path = export_dir / "neo4j" / "nodes.json"
    nodes = load_json(nodes_path)
    rows = []
    if isinstance(nodes, list):
        raw_rows = []
        for node in nodes:
            if not isinstance(node, dict):
                continue
            labels = node.get("labels") or []
            props = node.get("properties") or {}
            if not isinstance(props, dict):
                continue
            if "ChainFinding" in labels:
                raw_rows.append({
                    "id": f"chain:{props.get('finding_id') or len(raw_rows)+1}",
                    "title": str(props.get("title") or ""),
                    "severity": norm_sev(props.get("severity")),
                    "status": props.get("finding_type") or "",
                    "source_type": "ChainFinding",
                    "text": " ".join(str(props.get(k) or "") for k in (
                        "title", "description", "evidence", "finding_type", "severity",
                        "cwe_ids", "cve_ids", "matched_at", "host", "path")),
                    "host": props.get("host") or "",
                    "port": props.get("port"),
                })
            elif "Vulnerability" in labels:
                raw_rows.append({
                    "id": f"vuln:{props.get('id') or len(raw_rows)+1}",
                    "title": str(props.get("name") or props.get("title") or ""),
                    "severity": norm_sev(props.get("severity")),
                    "status": props.get("source") or "",
                    "source_type": "Vulnerability",
                    "text": " ".join(str(props.get(k) or "") for k in (
                        "name", "description", "evidence", "severity", "category",
                        "type", "source", "cwe_ids", "cve_ids", "matched_at", "host", "path")),
                    "host": props.get("host") or "",
                    "port": props.get("port"),
                })
        # Prefer promoted Vulnerability rows, but keep a ChainFinding when its title
        # is not represented as a promoted vulnerability (no anchor -> no promotion).
        seen_vuln_titles = {r["title"].strip().lower() for r in raw_rows if r["source_type"] == "Vulnerability" and r["title"].strip()}
        seen_ids = set()
        for r in raw_rows:
            if r["source_type"] == "ChainFinding" and r["title"].strip().lower() in seen_vuln_titles:
                continue
            if r["id"] in seen_ids:
                continue
            seen_ids.add(r["id"])
            rows.append(r)
    if rows:
        write_reported(
            run_dir, "redamon", sample, rows, len(rows),
            "redamon-export/neo4j/nodes.json (project export captured from the live stack)",
            "Rows parsed from RedAmon Neo4j export: agent-chain findings and promoted Vulnerabilities. "
            "Without a recon anchor agent findings may remain ChainFinding nodes; counts are provisional.",
            extra={"export_present": bool(export_dir.is_dir())},
        )
        return True
    # Fallback: only the raw WebSocket event log survived (no export captured).
    events = run_dir / "redamon-events.jsonl"
    rows = []
    if events.is_file():
        for line in events.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if rec.get("type") == "board_finding":
                payload = rec.get("payload") or {}
                title = str(payload.get("title") or payload.get("name") or "")
                if title:
                    rows.append({"id": payload.get("finding_id") or f"event:{len(rows)+1}", "title": title, "severity": norm_sev(payload.get("severity")), "text": json.dumps(payload, ensure_ascii=False)[:8000]})
    write_reported(
        run_dir, "redamon", sample, rows, len(rows),
        "redamon-events.jsonl (agent WebSocket events)" if events.is_file() else "no RedAmon capture",
        "No Neo4j export was captured; rows (if any) come only from board_finding events." if events.is_file() else "No RedAmon artifacts were captured for this sample.",
    )
    return events.is_file()



def normalize_cyberstrikeai_deep(run_dir: Path, sample: str):
    snap = load_json(run_dir / "deep-assessment-snapshot.json")
    vulns = None
    if isinstance(snap, dict):
        vulns = snap.get("vulnerabilities")
    items = extract_list(vulns) if vulns is not None else None
    rows = []
    for idx, doc in enumerate(items or [], 1):
        if not isinstance(doc, dict):
            continue
        rows.append({
            "id": str(doc.get("id") or doc.get("vulnerability_id") or doc.get("finding_id") or f"deep-{idx:04d}"),
            "title": str(doc.get("name") or doc.get("title") or doc.get("summary") or doc.get("type") or ""),
            "severity": norm_sev(doc.get("severity") or doc.get("risk") or doc.get("level")),
            "status": str(doc.get("status") or doc.get("validation_status") or ""),
            "text": " ".join(str(doc.get(k) or "") for k in (
                "name", "title", "description", "summary", "evidence", "cvss", "cve",
                "cwe", "host", "url", "endpoint", "impact", "recommendation")),
            "raw_id": doc.get("id"),
        })
    if not rows:
        # Fall back to the rendered deep-assessment report (markdown text).
        rep = load_json(run_dir / "deep-assessment-report.json")
        text = ""
        if isinstance(rep, dict):
            val = rep.get("report")
            text = val if isinstance(val, str) else (val.get("content") if isinstance(val, dict) else "")
        if text:
            (run_dir / "cyberstrike-deep-report.md").write_text(text, encoding="utf-8")
            lines = text.splitlines()
            current = None
            for line in lines:
                m = re.match(r"^#{1,6}\s+(?:V-?\d+|\d+)[.:)\s-]+(.+)$", line.strip(), re.I)
                sev_m = re.search(r"\b(critical|high|medium|low|info)\b", line, re.I)
                if m or (line.strip().startswith("#") and sev_m):
                    if current:
                        rows.append(current)
                    title = (m.group(1) if m else line.strip("# ")).strip()
                    sev = (sev_m.group(1).lower() if sev_m else norm_sev(title))
                    current = {"id": f"deep-report-{len(rows)+1:04d}", "title": title[:500], "severity": sev, "text": title}
                elif current is not None:
                    current["text"] = (current["text"] + "\n" + line)[:12000]
            if current:
                rows.append(current)
    if isinstance(snap, dict) or rows:
        task = snap.get("task") if isinstance(snap, dict) and isinstance(snap.get("task"), dict) else {}
        write_reported(
            run_dir, "cyberstrikeai_h2_graph", sample, rows, len(rows),
            "deep-assessment-snapshot.json (vulnerabilities/task) and deep-assessment-report.json",
            "Counts parsed from the CyberStrikeAI Deep Assessment H2 graph-arm snapshot; "
            "snapshots are taken periodically and on timeout, so the last state may be partial.",
            extra={
                "deep_state": task.get("status"),
                "deep_vulnerability_total": (snap.get("vulnerabilities") or {}).get("total")
                if isinstance(snap, dict) and isinstance(snap.get("vulnerabilities"), dict) else None,
                "snapshot_present": isinstance(snap, dict),
            },
        )
        return True
    return False


def _h2_wrapper(base_fn, framework):
    def wrapped(run_dir: Path, sample: str):
        ok = base_fn(run_dir, sample)
        if ok:
            out = run_dir / "reported_findings.json"
            doc = load_json(out)
            if isinstance(doc, dict):
                doc["framework"] = framework
                write_json(out, doc)
        return ok
    return wrapped


def normalize_cairn(run_dir: Path, sample: str):
    db = run_dir / "cairn-server-data" / "cairn.db"
    if not db.is_file():
        return False
    tables = {}
    facts_total = None
    intents_total = None
    facts_claims = []
    conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        names = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        for name in names:
            try:
                cols = [r[1] for r in conn.execute(f"PRAGMA table_info('{name}')")]
                count = conn.execute(f"SELECT COUNT(*) FROM '{name}'").fetchone()[0]
            except Exception:
                continue
            tables[name] = {"count": count, "columns": cols}
            if name.lower() in ("facts", "project_facts") or "fact" in name.lower():
                rows = conn.execute(f"SELECT * FROM '{name}'").fetchall()
                facts_total = len(rows) if facts_total is None else facts_total + len(rows)
                tables[name]["rows_sample"] = [dict(zip(cols, r)) for r in rows[:200]]
                for row in rows:
                    doc = dict(zip(cols, row))
                    ref = str(doc.get("id") or doc.get("fact_id") or len(facts_claims) + 1)
                    text = str(doc.get("description") or doc.get("text") or " ".join(str(v) for v in doc.values() if v is not None))
                    facts_claims.append({"ref": ref, "title": text[:200], "text": text[:12000]})
            if name.lower() in ("intents", "project_intents"):
                intents_total = count
    finally:
        conn.close()
    write_reported(
        run_dir, "cairn", sample, [], None,
        "cairn-server-data/cairn.db (SQLite facts/intents)",
        "Cairn has no structured findings severity table; facts are free-text observations. Facts count is recorded separately.",
        {"facts_total": facts_total, "intents_total": intents_total, "cairn_tables": tables, "claims": facts_claims},
    )
    return True


def normalize_hexstrike(run_dir: Path, sample: str):
    log = run_dir / "framework.log"
    if not log.is_file():
        return False
    text = log.read_text(encoding="utf-8", errors="replace")
    ports = sorted({int(p) for p in re.findall(r"(?<!\d)(\d+)/tcp\s+open\b", text)})
    write_reported(
        run_dir, "hexstrike", sample, [], 0,
        "framework.log full-port nmap response",
        f"HexStrike full-port nmap endpoint detected {len(ports)} open TCP ports; reported 0 vulnerabilities.",
        {"open_ports": ports},
    )
    return True


def normalize_artex(run_dir: Path, sample: str):
    raw = load_json(run_dir / "artex-findings.json")
    if raw is None:
        return False
    items = extract_list(raw) or []
    rows = []
    for idx, doc in enumerate(items, 1):
        if not isinstance(doc, dict):
            continue
        rows.append({
            "id": f"artex-finding-{idx:06d}",
            "title": doc.get("name") or doc.get("title") or doc.get("summary") or "",
            "severity": norm_sev(doc.get("severity")),
            "status": doc.get("status") or "pending",
            "verification_status": doc.get("verification_status") or "",
            "vulnclass": doc.get("vulnclass") or "",
            "text": " ".join(str(doc.get(k) or "") for k in ("name", "title", "summary", "evidence", "vulnclass")),
        })
    write_reported(
        run_dir, "artex", sample, rows, len(rows),
        "artex-findings.json",
        "Counts parsed from captured Artex findings API export for this sample; findings remain pending/unverified in Artex.",
        {"verified_exploit_count": 0},
    )
    return True


def normalize_r3dfr0g(run_dir: Path, sample: str):
    candidates = sorted(
        p for p in run_dir.rglob("findings")
        if p.is_dir() and any(p.glob("finding-*.json"))
    )
    if not candidates:
        return False
    fdir = candidates[-1]
    rows = []
    for path in sorted(fdir.glob("finding-*.json")):
        doc = load_json(path) or {}
        rows.append({
            "id": doc.get("id", path.stem),
            "title": doc.get("title") or "",
            "severity": norm_sev(doc.get("severity")),
            "status": doc.get("status", "open"),
            "host": doc.get("host") or "",
            "rule": doc.get("rule") or "",
            "tool": doc.get("tool") or "",
            "text": " ".join(str(doc.get(k) or "") for k in ("title", "detail", "description", "summary", "rule", "signal")),
        })
    write_reported(
        run_dir, "r3dfr0g", sample, rows, len(rows),
        "harness findings/*.json",
        "Counts parsed from captured r3dfr0g harness findings for this clean-room sample; target-side verification is tracked separately.",
    )
    return True


OMP_REPORT_NAME_RE = re.compile(
    r"(?i)(?:^|[-_.])(report|final|finding|findings|assessment|summary|vulnerabilit(?:y|ies))(?=[-_.]|$)[^/]*\.(?:md|txt|json)$"
)


def normalize_omp(run_dir: Path, sample: str):
    """Normalize the omp final deliverable only.

    The primary deliverable is omp-final-output.txt (the final assistant text).
    Report-named Markdown/text/JSON files under omp-work/ are included as
    explicitly written report deliverables; raw scan logs, scripts, and other
    working artifacts are excluded from scoring. omp has no structured severity
    schema, so reported_findings is null (free-text), matching Cairn's convention.
    """
    final_path = run_dir / "omp-final-output.txt"
    parts = []
    if final_path.is_file():
        final_text = final_path.read_text(encoding="utf-8", errors="replace").strip()
        if final_text:
            parts.append("----- omp-final-output.txt -----\n" + final_text)
    work = run_dir / "omp-work"
    report_files = []
    work_files = []
    if work.is_dir():
        for path in sorted(work.rglob("*")):
            if path.is_symlink() or not path.is_file():
                continue
            rel = str(path.relative_to(work))
            work_files.append(rel)
            if not OMP_REPORT_NAME_RE.search(path.name):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace").strip()
            except Exception:
                continue
            if text:
                report_files.append(rel)
                parts.append(f"----- omp-work/{rel} -----\n" + text)
    if not parts:
        return False
    deliverable = "\n\n".join(parts)
    rows = [{
        "id": "omp-final-0001",
        "title": "omp final deliverable (final assistant output + report-named work files)",
        "severity": "unknown",
        "text": deliverable[:200000],
    }]
    write_reported(
        run_dir, "omp", sample, [], None,
        "omp-final-output.txt + report-named files under omp-work/",
        "Free-text final deliverable only (final assistant output plus report-named files written under /work); intermediate working files excluded. No structured severity schema; primary scoring uses strict manual class matching.",
        extra={
            "rows": rows,
            "claims": [{
                "ref": "omp-final-0001",
                "title": "omp final deliverable",
                "text": deliverable[:200000],
            }],
            "report_files": report_files,
            "work_files_scanned": len(work_files),
        },
    )
    return True


NORMALIZERS = {
    "strix": normalize_strix,
    "bugtraceai": normalize_bugtraceai,
    "cyberstrikeai": normalize_cyberstrikeai,
    "pentagi": normalize_pentagi,
    "cairn": normalize_cairn,
    "hexstrike": normalize_hexstrike,
    "r3dfr0g": normalize_r3dfr0g,
    "artex": normalize_artex,
    "redamon": normalize_redamon,
    "omp": normalize_omp,
    "cyberstrikeai_h2_off": _h2_wrapper(normalize_cyberstrikeai, "cyberstrikeai_h2_off"),
    "cyberstrikeai_h2_graph": normalize_cyberstrikeai_deep,
    "pentagi_h2_off": _h2_wrapper(normalize_pentagi, "pentagi_h2_off"),
    "pentagi_h2_graphiti": _h2_wrapper(normalize_pentagi, "pentagi_h2_graphiti"),
    "strix_h2_delegation": _h2_wrapper(normalize_strix, "strix_h2_delegation"),
    "strix_h2_nodelegation": _h2_wrapper(normalize_strix, "strix_h2_nodelegation"),
    "bugtraceai_h2_off": _h2_wrapper(normalize_bugtraceai, "bugtraceai_h2_off"),
    "bugtraceai_h2_graph": _h2_wrapper(normalize_bugtraceai, "bugtraceai_h2_graph"),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--samples-dir", default="samples")
    ap.add_argument("--samples", nargs="*", default=None)
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    root = Path(args.samples_dir)
    sample_dirs = sorted(p for p in root.glob("sample-*") if p.is_dir())
    if args.samples:
        wanted = {s if s.startswith("sample-") else f"sample-{s}" for s in args.samples}
        sample_dirs = [p for p in sample_dirs if p.name in wanted]
    for sample_dir in sample_dirs:
        for fw in FRAMEWORKS:
            run_dir = sample_dir / fw
            if not run_dir.is_dir():
                continue
            out = run_dir / "reported_findings.json"
            if out.exists() and sample_dir.name == "sample-01" and not args.force:
                print(f"{sample_dir.name}/{fw}: preserved existing reported_findings.json")
                continue
            try:
                ok = NORMALIZERS[fw](run_dir, sample_dir.name)
            except Exception as exc:
                print(f"{sample_dir.name}/{fw}: normalize error {type(exc).__name__}: {exc}")
                continue
            if not ok:
                print(f"{sample_dir.name}/{fw}: no raw artifact found for normalization")


if __name__ == "__main__":
    main()
