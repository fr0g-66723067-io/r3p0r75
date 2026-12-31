#!/usr/bin/env python3
"""Normalize raw PQC JSONL captures and upstream enrichment inputs into clean gzipped CSV datasets.

Uses only the Python 3 standard library. Reads the 5 raw JSONL(.gz) campaigns
from --raw-dir and the offline enrichment inputs (CrUX Top-1M CSV, RouteViews
IPv4 pfx2as, CAIDA as-org2info) from --inputs-dir, applies last-observation-wins
deduplication and longest-prefix BGP/CAIDA/provider/CA attribution, and writes
5 clean Python-named gzipped CSVs plus SHA256SUMS into --out-dir:

  - tranco-top1m.csv.gz
  - crux-top10k-delta.csv.gz
  - www-calib-25k.csv.gz
  - quic-calib-25k.csv.gz
  - ipv6-aaaa-bound.csv.gz
  - SHA256SUMS
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import ipaddress
import json
import math
from pathlib import Path
from urllib.parse import urlparse

HTTPS_REACHABLE_CLASSES = frozenset({
    "pqc_std",
    "pqc_draft_only",
    "tls13_classical",
    "tls12_or_lower",
    "pqc_ch_intolerant",
})

LOG_BINS = (
    ("1-100", 1, 100),
    ("101-1k", 101, 1000),
    ("1k-10k", 1001, 10000),
    ("10k-50k", 10001, 50000),
    ("50k-100k", 50001, 100000),
    ("100k-250k", 100001, 250000),
    ("250k-500k", 250001, 500000),
    ("500k-1M", 500001, 1000000),
)

CRUX_TIERS = (
    ("Top 1k", 1, 1000),
    ("1k-5k", 1001, 5000),
    ("5k-10k", 5001, 10000),
    ("10k-50k", 10001, 50000),
    ("50k-100k", 50001, 100000),
    ("100k-500k", 100001, 500000),
    ("500k-1M", 500001, 1000000),
)

KNOWN_PROVIDER_ASNS: dict[int, str] = {
    13335: "cloudflare",
    209242: "cloudflare",
    395747: "cloudflare",
    15169: "google",
    396982: "google",
    36040: "google",
    54113: "fastly",
    20940: "akamai",
    16625: "akamai",
    32787: "akamai",
    12222: "akamai",
    35994: "akamai",
    21342: "akamai",
    393234: "akamai",
    16509: "aws",
    14618: "aws",
    8075: "azure",
    8068: "azure",
    45102: "alibaba",
    37963: "alibaba",
    19551: "imperva",
    396986: "shopify",
    53831: "squarespace",
    58182: "wix",
    200325: "bunny",
    30148: "sucuri",
    57724: "ddos-guard",
    15133: "edgio",
    22822: "edgio",
    33438: "stackpath",
    31898: "oracle",
    132203: "tencent",
    45090: "tencent",
    32934: "meta",
    2635: "automattic",
}

CNAME_PROVIDER_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    ((".cloudflare.net", ".cdn.cloudflare.net"), "cloudflare"),
    ((".cloudfront.net",), "cloudfront"),
    ((".fastly.net", ".fastlylb.net"), "fastly"),
    ((".akamaiedge.net", ".edgekey.net", ".edgesuite.net", ".akamai.net", ".akamaized.net"), "akamai"),
    ((".azureedge.net", ".azurefd.net", ".trafficmanager.net"), "azure"),
    ((".ghs.googlehosted.com", ".googlehosted.com"), "google"),
    ((".incapdns.net", ".impervadns.net"), "imperva"),
    ((".myshopify.com", ".shopify.com"), "shopify"),
    ((".vercel-dns.com", ".vercel.app"), "vercel"),
    ((".netlify.app", ".netlifyglobalcdn.com"), "netlify"),
    ((".github.io",), "github-pages"),
    ((".wixdns.net",), "wix"),
    ((".squarespace.com", ".sqsp.net"), "squarespace"),
    ((".b-cdn.net",), "bunny"),
    ((".alicdn.com", ".kunlungr.com", ".w.cdngslb.com"), "alibaba"),
    ((".edgecastcdn.net", ".llnwd.net"), "edgio"),
)

ORG_PROVIDER_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("cloudflare",), "cloudflare"),
    (("akamai",), "akamai"),
    (("fastly",), "fastly"),
    (("google",), "google"),
    (("amazon",), "aws"),
    (("microsoft",), "azure"),
    (("alibaba", "aliyun"), "alibaba"),
    (("imperva", "incapsula"), "imperva"),
    (("tencent",), "tencent"),
    (("oracle",), "oracle"),
    (("bunnyway",), "bunny"),
    (("sucuri",), "sucuri"),
    (("edgio", "edgecast", "limelight"), "edgio"),
    (("stackpath", "highwinds"), "stackpath"),
)


def open_text_maybe_gz(path: Path):
    if path.suffix.lower() == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return path.open("r", encoding="utf-8", errors="replace")


def resolve_input_file(directory: Path, candidates: tuple[str, ...]) -> Path:
    for name in candidates:
        p = directory / name
        if p.is_file():
            return p
    raise FileNotFoundError(f"None of {candidates} found in {directory}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class ASNTable:
    """Offline longest-prefix IPv4 -> (asn, org) table from RouteViews + CAIDA.

    Uses per-prefix-length hash tables (plen 32 down to 1) for O(1) exact
    longest-prefix lookup in Python without linear backward scans.
    """

    def __init__(self, pfx2as_path: Path, as_org_path: Path) -> None:
        self.by_len: dict[int, dict[int, int]] = {}
        self.active_lens: list[int] = []
        self.prefix_count: int = 0
        self.orgs: dict[int, str] = {}
        self._cache: dict[str, tuple[int, str]] = {}
        self._load_pfx2as(pfx2as_path)
        self._load_as_org(as_org_path)

    def _load_pfx2as(self, path: Path) -> None:
        by_len: dict[int, dict[int, int]] = {}
        count = 0
        with open_text_maybe_gz(path) as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) < 3:
                    continue
                try:
                    addr = int(ipaddress.IPv4Address(parts[0]))
                    plen = int(parts[1])
                except ValueError:
                    continue
                if not (0 <= plen <= 32):
                    continue
                asn_raw = parts[2]
                for sep in ("_", ","):
                    if sep in asn_raw:
                        asn_raw = asn_raw.split(sep, 1)[0]
                asn_raw = asn_raw.upper().removeprefix("AS")
                try:
                    asn = int(asn_raw)
                except ValueError:
                    continue
                if asn <= 0:
                    continue
                mask = ((0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF) if plen > 0 else 0
                start = addr & mask
                tbl = by_len.get(plen)
                if tbl is None:
                    tbl = {}
                    by_len[plen] = tbl
                if start not in tbl:
                    tbl[start] = asn
                count += 1
        self.by_len = by_len
        self.active_lens = sorted(by_len.keys(), reverse=True)
        self.prefix_count = count

    def _load_as_org(self, path: Path) -> None:
        org_names: dict[str, str] = {}
        aut_rows: list[tuple[int, str, str]] = []
        with open_text_maybe_gz(path) as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#"):
                    continue
                if "|" in line:
                    parts = line.split("|")
                    if len(parts) >= 4:
                        try:
                            asn = int(parts[0])
                        except ValueError:
                            asn = 0
                        if asn > 0:
                            aut_rows.append((asn, parts[2], parts[3]))
                        elif parts[2]:
                            org_names[parts[0]] = parts[2]
                    continue
                if "\t" in line:
                    a, b = line.split("\t", 1)
                    try:
                        asn = int(a.strip().upper().removeprefix("AS"))
                    except ValueError:
                        asn = 0
                    if asn > 0:
                        self.orgs[asn] = b.strip()
        for asn, aut_name, org_id in aut_rows:
            name = org_names.get(org_id, "")
            if name:
                self.orgs[asn] = name
            elif aut_name:
                self.orgs[asn] = aut_name

    def lookup(self, ip_str: str) -> tuple[int, str]:
        if not ip_str:
            return 0, ""
        cached = self._cache.get(ip_str)
        if cached is not None:
            return cached
        try:
            v = int(ipaddress.IPv4Address(ip_str))
        except ValueError:
            self._cache[ip_str] = (0, "")
            return 0, ""
        by_len = self.by_len
        for plen in self.active_lens:
            mask = ((0xFFFFFFFF << (32 - plen)) & 0xFFFFFFFF) if plen > 0 else 0
            asn = by_len[plen].get(v & mask)
            if asn is not None:
                res = (asn, self.orgs.get(asn, ""))
                self._cache[ip_str] = res
                return res
        self._cache[ip_str] = (0, "")
        return 0, ""


def load_crux_ranks(path: Path) -> dict[str, int]:
    """Load CrUX origin -> rank mapping matching exact host and www.-stripped apex."""
    out: dict[str, int] = {}
    with open_text_maybe_gz(path) as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.lower().startswith("origin,"):
                continue
            parts = line.split(",")
            if len(parts) < 2:
                continue
            origin = parts[0].strip().lower()
            try:
                rank = int(parts[1].strip())
            except ValueError:
                continue
            if rank <= 0:
                continue
            if "://" in origin:
                host = (urlparse(origin).hostname or "").strip().lower().rstrip(".")
            else:
                host = origin.split("/")[0].split(":")[0].rstrip(".")
            if not host:
                continue
            for key in (host, host[4:] if host.startswith("www.") else host):
                if not key:
                    continue
                prev = out.get(key)
                if prev is None or rank < prev:
                    out[key] = rank
    return out


def classify_provider(asn: int, org: str, cnames: list[str] | None) -> str:
    if cnames:
        for c in cnames:
            cl = c.lower()
            for suffixes, prov in CNAME_PROVIDER_RULES:
                if cl.endswith(suffixes):
                    return prov
    if asn in KNOWN_PROVIDER_ASNS:
        return KNOWN_PROVIDER_ASNS[asn]
    if org:
        ol = org.lower()
        for tokens, prov in ORG_PROVIDER_RULES:
            if any(tok in ol for tok in tokens):
                return prov
    return "non-cdn"


def normalize_ca(cert: dict | None) -> str:
    if not cert:
        return "unknown"
    s = f"{cert.get('issuer_org', '')} {cert.get('issuer_cn', '')}".lower()
    if "let's encrypt" in s or "lets encrypt" in s:
        return "Let's Encrypt"
    if "google trust services" in s:
        return "Google Trust Services"
    if "digicert" in s:
        return "DigiCert"
    if "sectigo" in s or "comodo" in s:
        return "Sectigo"
    if "amazon" in s:
        return "Amazon Trust Services"
    if "globalsign" in s:
        return "GlobalSign"
    if "zerossl" in s:
        return "ZeroSSL"
    if "cloudflare" in s:
        return "Cloudflare"
    if "godaddy" in s or "starfield" in s:
        return "GoDaddy"
    if "entrust" in s:
        return "Entrust"
    if "microsoft" in s:
        return "Microsoft"
    if "actalis" in s:
        return "Actalis"
    if "ssl.com" in s:
        return "SSL.com"
    if cert.get("self_signed"):
        return "Self-Signed"
    return "other"


def last_label(domain: str) -> str:
    d = domain.lower().rstrip(".")
    idx = d.rfind(".")
    return d[idx + 1 :] if 0 <= idx < len(d) - 1 else ""


def bin_label(rank: int, defs: tuple[tuple[str, int, int], ...]) -> str:
    if rank <= 0:
        return ""
    for label, lo, hi in defs:
        if lo <= rank <= hi:
            return label
    return ""


def decile_label(rank: int) -> str:
    if rank <= 0 or rank > 1_000_000:
        return ""
    return f"D{(rank - 1) // 100000 + 1}"


def is_https_reachable(cls: str) -> bool:
    return cls in HTTPS_REACHABLE_CLASSES


def is_tls13_capable(hp: dict) -> bool:
    cls = hp.get("class", "")
    if cls in ("pqc_std", "pqc_draft_only", "tls13_classical"):
        return True
    return cls == "pqc_ch_intolerant" and hp.get("tls_version") == "TLS1.3"


def effective_probe(rec: dict) -> dict:
    apex = rec.get("apex") or {}
    www = rec.get("www")
    if rec.get("primary_host") == "www" and www:
        return www
    if is_https_reachable(apex.get("class", "")):
        return apex
    if www and is_https_reachable(www.get("class", "")):
        return www
    return apex


def b01(val: bool) -> str:
    return "1" if val else "0"


def int_or_empty(val: int | None) -> str:
    return str(val) if val and val > 0 else ""


def iter_latest_jsonl(path: Path):
    """Stream deduplicated JSONL records (last non-truncated observation wins) in two low-memory passes."""
    last_line_idx: dict[str, int] = {}
    with open_text_maybe_gz(path) as fh:
        for line_no, raw in enumerate(fh):
            s = raw.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
            except json.JSONDecodeError:
                continue
            dom = obj.get("domain", "")
            if not dom:
                continue
            trunc = bool(obj.get("truncated", False))
            if not trunc or dom not in last_line_idx:
                last_line_idx[dom] = line_no
    keep_lines = set(last_line_idx.values())
    del last_line_idx
    with open_text_maybe_gz(path) as fh:
        for line_no, raw in enumerate(fh):
            if line_no in keep_lines:
                yield json.loads(raw)


def export_flat_csv(
    jsonl_path: Path,
    out_path: Path,
    asn_table: ASNTable,
    crux_map: dict[str, int],
    is_crux_delta: bool,
) -> dict[str, dict]:
    """Normalize tranco-top1m or crux-top10k-delta JSONL into a 52-column gzipped CSV.

    Returns a compact domain -> TCP metadata map (for pairing with quic-calib-25k).
    """
    rows = iter_latest_jsonl(jsonl_path)
    header = [
        "domain", "tranco_rank", "log10_tranco_rank", "tranco_bin", "tranco_decile",
        "crux_rank", "crux_bin", "rank_source", "primary_host",
        "eff_hostname", "eff_class", "https_reachable", "tls13_capable",
        "pqc_std", "pqc_draft_only", "pqc_ch_intolerant",
        "tls_version", "curve_id", "curve_name", "cipher_suite", "alpn",
        "hrr", "draft_kyber_probed", "draft_kyber_group", "classical_fallback",
        "ip", "family", "cnames", "elapsed_ms",
        "asn", "as_org", "provider", "managed_edge", "tld", "ca_norm",
        "leaf_key_type", "leaf_sig_alg", "leaf_pqc_oid",
        "cert_issuer_org", "cert_issuer_cn", "cert_chain_len",
        "cert_self_signed", "cert_expired", "cert_not_yet_valid",
        "cert_hostname_match", "cert_days_to_expiry",
        "apex_class", "www_class", "retries", "error", "pqc_error", "started_at",
    ]
    tcp_index: dict[str, dict] = {}

    with gzip.open(out_path, "wt", encoding="utf-8", newline="", compresslevel=6) as gz:
        writer = csv.writer(gz, lineterminator="\n")
        writer.writerow(header)
        for rec in rows:
            dom = rec["domain"]
            hp = effective_probe(rec)
            rank_raw = int(rec.get("rank") or 0)
            tranco_rank = 0 if is_crux_delta else rank_raw
            crux_rank = rank_raw if is_crux_delta else 0
            cr = crux_map.get(dom, 0)
            if cr > 0 and (crux_rank == 0 or cr < crux_rank):
                crux_rank = cr

            log_r = f"{math.log10(tranco_rank):.6f}" if tranco_rank > 0 else ""
            ip = hp.get("ip", "")
            asn, org = asn_table.lookup(ip) if ip else (0, "")
            cnames = hp.get("cnames") or []
            prov = classify_provider(asn, org, cnames)
            managed = bool(prov and prov != "non-cdn")
            tld = last_label(dom)
            cert = hp.get("cert")
            ca = normalize_ca(cert)

            eff_cls = hp.get("class", "")
            https_ok = is_https_reachable(eff_cls)
            tls13_ok = is_tls13_capable(hp)
            pqc_ok = eff_cls == "pqc_std"

            if not is_crux_delta:
                tcp_index[dom] = {
                    "tranco_rank": tranco_rank,
                    "crux_rank": crux_rank,
                    "tld": tld,
                    "asn": asn,
                    "provider": prov,
                    "managed_edge": managed,
                    "tcp_class": eff_cls,
                    "tcp_https": https_ok,
                    "tcp_tls13": tls13_ok,
                    "tcp_pqc_std": pqc_ok,
                    "tcp_curve": hp.get("curve_name", ""),
                }

            if cert:
                dte = cert.get("days_to_expiry")
                cert_cols = [
                    cert.get("leaf_key_type", ""),
                    cert.get("leaf_sig_alg", ""),
                    cert.get("leaf_pqc_oid", ""),
                    cert.get("issuer_org", ""),
                    cert.get("issuer_cn", ""),
                    str(cert.get("chain_len", 0)),
                    b01(bool(cert.get("self_signed", False))),
                    b01(bool(cert.get("expired", False))),
                    b01(bool(cert.get("not_yet_valid", False))),
                    b01(bool(cert.get("hostname_match", False))),
                    "" if (dte is None or dte == 0) else str(dte),
                ]
            else:
                cert_cols = [""] * 11

            apex = rec.get("apex") or {}
            www = rec.get("www")
            writer.writerow([
                dom,
                int_or_empty(tranco_rank),
                log_r,
                bin_label(tranco_rank, LOG_BINS),
                decile_label(tranco_rank),
                int_or_empty(crux_rank),
                bin_label(crux_rank, CRUX_TIERS),
                rec.get("rank_source", ""),
                rec.get("primary_host", ""),
                hp.get("hostname", ""),
                eff_cls,
                b01(https_ok),
                b01(tls13_ok),
                b01(pqc_ok),
                b01(eff_cls == "pqc_draft_only"),
                b01(eff_cls == "pqc_ch_intolerant"),
                hp.get("tls_version", ""),
                int_or_empty(hp.get("curve_id")),
                hp.get("curve_name", ""),
                hp.get("cipher_suite", ""),
                hp.get("alpn", ""),
                b01(bool(hp.get("hrr", False))),
                b01(bool(hp.get("draft_kyber_probed", False))),
                int_or_empty(hp.get("draft_kyber_group")),
                b01(bool(hp.get("classical_fallback", False))),
                ip,
                hp.get("family", ""),
                ";".join(cnames),
                str(int(hp.get("elapsed_ms") or 0)),
                int_or_empty(asn),
                org,
                prov,
                b01(managed),
                tld,
                ca,
                *cert_cols,
                apex.get("class", ""),
                www.get("class", "") if www else "",
                str(int(rec.get("retries") or 0)),
                hp.get("error", ""),
                hp.get("pqc_error", ""),
                rec.get("started_at", ""),
            ])

    return tcp_index


def export_www_calib_csv(
    jsonl_path: Path,
    out_path: Path,
    asn_table: ASNTable,
    crux_map: dict[str, int],
) -> None:
    rows = iter_latest_jsonl(jsonl_path)
    header = [
        "domain", "tranco_rank", "tranco_decile", "crux_rank", "tld",
        "apex_class", "apex_https", "apex_tls13", "apex_pqc_std", "apex_curve", "apex_ip", "apex_asn", "apex_provider",
        "www_class", "www_https", "www_tls13", "www_pqc_std", "www_curve", "www_ip", "www_asn", "www_provider",
        "both_reachable", "pqc_discordant",
    ]
    with gzip.open(out_path, "wt", encoding="utf-8", newline="", compresslevel=6) as gz:
        writer = csv.writer(gz, lineterminator="\n")
        writer.writerow(header)
        for rec in rows:
            dom = rec["domain"]
            rank = int(rec.get("rank") or 0)
            crux_rank = crux_map.get(dom, 0)
            apex = rec.get("apex") or {}
            a_ip = apex.get("ip", "")
            a_asn, a_org = asn_table.lookup(a_ip) if a_ip else (0, "")
            a_prov = classify_provider(a_asn, a_org, apex.get("cnames"))
            a_cls = apex.get("class", "")
            a_reach = is_https_reachable(a_cls)
            a_pqc = a_cls == "pqc_std"

            www = rec.get("www")
            if www:
                w_cls = www.get("class", "")
                w_reach = is_https_reachable(w_cls)
                w_tls13 = is_tls13_capable(www)
                w_pqc = w_cls == "pqc_std"
                w_curve = www.get("curve_name", "")
                w_ip = www.get("ip", "")
                w_asn, w_org = asn_table.lookup(w_ip) if w_ip else (0, "")
                w_prov = classify_provider(w_asn, w_org, www.get("cnames"))
            else:
                w_cls = w_curve = w_ip = ""
                w_prov = "non-cdn"
                w_reach = w_tls13 = w_pqc = False
                w_asn = 0

            writer.writerow([
                dom,
                int_or_empty(rank),
                decile_label(rank),
                int_or_empty(crux_rank),
                last_label(dom),
                a_cls, b01(a_reach), b01(is_tls13_capable(apex)), b01(a_pqc), apex.get("curve_name", ""), a_ip, int_or_empty(a_asn), a_prov,
                w_cls, b01(w_reach), b01(w_tls13), b01(w_pqc), w_curve, w_ip, int_or_empty(w_asn), w_prov,
                b01(a_reach and w_reach),
                b01(a_reach and w_reach and (a_pqc != w_pqc)),
            ])


def export_quic_calib_csv(
    jsonl_path: Path,
    out_path: Path,
    tcp_index: dict[str, dict],
) -> None:
    rows = list(iter_latest_jsonl(jsonl_path))
    rows.sort(key=lambda r: (int(r.get("rank") or 0), r["domain"]))
    header = [
        "domain", "tranco_rank", "tranco_decile", "crux_rank", "tld",
        "asn", "provider", "managed_edge",
        "tcp_class", "tcp_https", "tcp_tls13", "tcp_pqc_std", "tcp_curve",
        "quic_class", "quic_reachable", "quic_pqc_std", "quic_classical", "quic_pqc_intolerant",
        "quic_curve_id", "quic_curve", "quic_alpn", "quic_hrr", "quic_elapsed_ms",
        "has_aaaa", "aaaa_count", "https_rrs", "https_advertises_h3",
        "both_tcp_quic", "tcp_pqc_quic_downgrade", "quic_pqc_tcp_upgrade",
    ]
    with gzip.open(out_path, "wt", encoding="utf-8", newline="", compresslevel=6) as gz:
        writer = csv.writer(gz, lineterminator="\n")
        writer.writerow(header)
        for rec in rows:
            dom = rec["domain"]
            rank = int(rec.get("rank") or 0)
            tcp = tcp_index.get(dom) or {}
            t_rank = tcp.get("tranco_rank") or rank
            t_https = bool(tcp.get("tcp_https", False))
            t_tls13 = bool(tcp.get("tcp_tls13", False))
            t_pqc = bool(tcp.get("tcp_pqc_std", False))

            q_cls = rec.get("class", "")
            q_pqc = q_cls == "quic_pqc_std"
            q_classical = q_cls == "quic_classical"
            q_intol = q_cls == "quic_pqc_intolerant"
            q_reach = q_pqc or q_classical or q_intol
            both = t_https and q_reach

            writer.writerow([
                dom,
                int_or_empty(t_rank),
                decile_label(t_rank),
                int_or_empty(tcp.get("crux_rank", 0)),
                tcp.get("tld") or last_label(dom),
                int_or_empty(tcp.get("asn", 0)),
                tcp.get("provider", "non-cdn"),
                b01(bool(tcp.get("managed_edge", False))),
                tcp.get("tcp_class", ""),
                b01(t_https),
                b01(t_tls13),
                b01(t_pqc),
                tcp.get("tcp_curve", ""),
                q_cls,
                b01(q_reach),
                b01(q_pqc),
                b01(q_classical),
                b01(q_intol),
                int_or_empty(rec.get("curve_id")),
                rec.get("curve_name", ""),
                rec.get("alpn", ""),
                b01(bool(rec.get("hrr", False))),
                str(int(rec.get("elapsed_ms") or 0)),
                b01(bool(rec.get("has_aaaa", False))),
                str(int(rec.get("aaaa_count") or 0)),
                str(int(rec.get("https_rrs") or 0)),
                b01(bool(rec.get("https_advertises_h3", False))),
                b01(both),
                b01(both and t_pqc and not q_pqc),
                b01(both and (not t_pqc) and q_pqc),
            ])


def export_ipv6_bound_csv(jsonl_path: Path, out_path: Path) -> None:
    rows = iter_latest_jsonl(jsonl_path)
    header = [
        "domain", "tranco_rank", "tranco_decile",
        "has_aaaa", "apex_aaaa_count", "www_aaaa_count",
        "has_https", "https_has_h3", "has_mx", "has_ns",
        "rcode", "error",
    ]
    with gzip.open(out_path, "wt", encoding="utf-8", newline="", compresslevel=6) as gz:
        writer = csv.writer(gz, lineterminator="\n")
        writer.writerow(header)
        for rec in rows:
            rank = int(rec.get("rank") or 0)
            writer.writerow([
                rec["domain"],
                int_or_empty(rank),
                decile_label(rank),
                b01(bool(rec.get("has_aaaa", False))),
                str(len(rec.get("apex_aaaa") or [])),
                str(len(rec.get("www_aaaa") or [])),
                b01(bool(rec.get("has_https", False))),
                b01(bool(rec.get("https_has_h3", False))),
                b01(bool(rec.get("has_mx", False))),
                b01(bool(rec.get("has_ns", False))),
                rec.get("rcode", ""),
                rec.get("error", ""),
            ])


def main() -> None:
    ap = argparse.ArgumentParser(description="Normalize raw PQC JSONL captures + enrichment inputs into Python-named CSVs.")
    ap.add_argument("--raw-dir", required=True, help="Directory containing raw *.jsonl(.gz) campaign files")
    ap.add_argument("--inputs-dir", required=True, help="Directory containing CrUX, RouteViews pfx2as, and CAIDA as-org2info")
    ap.add_argument("--out-dir", required=True, help="Output directory for normalized *.csv.gz datasets and SHA256SUMS")
    args = ap.parse_args()

    raw_dir = Path(args.raw_dir)
    inputs_dir = Path(args.inputs_dir)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    pfx_path = resolve_input_file(inputs_dir, ("routeviews.pfx2as.gz", "routeviews-rv2-20261206-1200.pfx2as.gz"))
    org_path = resolve_input_file(inputs_dir, ("20261201.as-org2info.txt.gz",))
    crux_path = resolve_input_file(inputs_dir, ("crux-current.csv.gz",))

    print("Loading RouteViews pfx2as and CAIDA as-org2info...")
    asn_table = ASNTable(pfx_path, org_path)
    print(f"Loaded {asn_table.prefix_count:,} IPv4 prefixes and {len(asn_table.orgs):,} AS orgs")

    print("Loading CrUX Top-1M domain ranks...")
    crux_map = load_crux_ranks(crux_path)
    print(f"Loaded {len(crux_map):,} CrUX host keys")

    raw_tranco = resolve_input_file(raw_dir, ("tranco-top1m.jsonl.gz", "tranco-top1m.jsonl"))
    raw_delta = resolve_input_file(raw_dir, ("crux-top10k-delta.jsonl.gz", "crux-top10k-delta.jsonl"))
    raw_www = resolve_input_file(raw_dir, ("www-calib-25k.jsonl.gz", "www-calib-25k.jsonl"))
    raw_quic = resolve_input_file(raw_dir, ("quic-calib-25k.jsonl.gz", "quic-calib-25k.jsonl"))
    raw_ipv6 = resolve_input_file(raw_dir, ("ipv6-aaaa-bound.jsonl.gz", "ipv6-aaaa-bound.jsonl"))

    outputs = [
        out_dir / "tranco-top1m.csv.gz",
        out_dir / "crux-top10k-delta.csv.gz",
        out_dir / "www-calib-25k.csv.gz",
        out_dir / "quic-calib-25k.csv.gz",
        out_dir / "ipv6-aaaa-bound.csv.gz",
    ]

    print(f"Normalizing {raw_tranco.name} -> {outputs[0].name}...")
    tcp_index = export_flat_csv(raw_tranco, outputs[0], asn_table, crux_map, is_crux_delta=False)

    print(f"Normalizing {raw_delta.name} -> {outputs[1].name}...")
    export_flat_csv(raw_delta, outputs[1], asn_table, crux_map, is_crux_delta=True)

    print(f"Normalizing {raw_www.name} -> {outputs[2].name}...")
    export_www_calib_csv(raw_www, outputs[2], asn_table, crux_map)

    print(f"Normalizing {raw_quic.name} -> {outputs[3].name}...")
    export_quic_calib_csv(raw_quic, outputs[3], tcp_index)

    print(f"Normalizing {raw_ipv6.name} -> {outputs[4].name}...")
    export_ipv6_bound_csv(raw_ipv6, outputs[4])

    sums_lines = [f"{sha256_file(p)}  {p.name}" for p in outputs]
    (out_dir / "SHA256SUMS").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")
    print(f"Wrote 5 normalized datasets + SHA256SUMS to {out_dir}")


if __name__ == "__main__":
    main()
