#!/usr/bin/env python3
"""Pure-Python pcap parser for target-facing empirical network metrics."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import socket
import struct
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def entropy(counts):
    total = sum(counts.values())
    if total <= 0:
        return 0.0
    return -sum((n / total) * math.log2(n / total) for n in counts.values() if n > 0)


def parse_pcap(path: str, target_ip: str):
    pcap_bytes = os.path.getsize(path)
    with open(path, "rb") as f:
        header = f.read(24)
        if len(header) < 24:
            raise ValueError("pcap too short")
        magic = header[:4]
        if magic == b"\xd4\xc3\xb2\xa1":
            endian, nano = "<", False
        elif magic == b"\xa1\xb2\xc3\xd4":
            endian, nano = ">", False
        elif magic == b"\x4d\x3c\xb2\xa1":
            endian, nano = "<", True
        elif magic == b"\xa1\xb2\x3c\x4d":
            endian, nano = ">", True
        else:
            raise ValueError(f"unsupported pcap magic {magic.hex()} (pcapng not supported)")
        _, _, _, _, _, _, network = struct.unpack(endian + "IHHiIII", header)
        if network == 1:
            link = "ethernet"
        elif network == 113:
            link = "linux_sll"
        else:
            link = f"linktype_{network}"

        target = socket.inet_aton(target_ip)
        total_packets = 0
        total_bytes = 0
        target_packets = 0
        target_bytes = 0
        src_to_target_packets = 0
        src_to_target_bytes = 0
        target_to_src_packets = 0
        target_to_src_bytes = 0
        proto_counts = Counter()
        port_packets = Counter()
        port_bytes = Counter()
        port_first = {}
        port_last = {}
        flags = Counter()
        streams = set()
        target_timestamps = []
        all_timestamps = []
        malformed = 0

        def ts_value(sec, frac):
            return sec + (frac / 1e9 if nano else frac / 1e6)

        while True:
            record_header = f.read(16)
            if not record_header:
                break
            if len(record_header) < 16:
                malformed += 1
                break
            sec, frac, incl_len, orig_len = struct.unpack(endian + "IIII", record_header)
            frame = f.read(incl_len)
            if len(frame) < incl_len:
                malformed += 1
                break
            total_packets += 1
            total_bytes += orig_len
            ts = ts_value(sec, frac)
            all_timestamps.append(ts)
            ip_off = None
            if link == "ethernet":
                if len(frame) < 14:
                    malformed += 1
                    continue
                eth_type = struct.unpack("!H", frame[12:14])[0]
                if eth_type == 0x0800:
                    ip_off = 14
                elif eth_type == 0x86DD:
                    ip_off = 14
            elif link == "linux_sll":
                if len(frame) < 16:
                    malformed += 1
                    continue
                eth_type = struct.unpack("!H", frame[14:16])[0]
                if eth_type == 0x0800:
                    ip_off = 16
                elif eth_type == 0x86DD:
                    ip_off = 16
            if ip_off is None or len(frame) < ip_off + 20:
                continue
            version = frame[ip_off] >> 4
            if version != 4:
                continue
            ihl = (frame[ip_off] & 0x0F) * 4
            if ihl < 20 or len(frame) < ip_off + ihl:
                malformed += 1
                continue
            total_len = struct.unpack("!H", frame[ip_off + 2:ip_off + 4])[0]
            proto = frame[ip_off + 9]
            src = frame[ip_off + 12:ip_off + 16]
            dst = frame[ip_off + 16:ip_off + 20]
            if src != target and dst != target:
                continue
            target_packets += 1
            target_bytes += orig_len
            target_timestamps.append(ts)
            if dst == target:
                src_to_target_packets += 1
                src_to_target_bytes += orig_len
            else:
                target_to_src_packets += 1
                target_to_src_bytes += orig_len
            payload_len = max(0, total_len - ihl)
            l4 = ip_off + ihl
            if proto == 6 and len(frame) >= l4 + 20:
                proto_counts["tcp"] += 1
                sport, dport, seq, ack = struct.unpack("!HHII", frame[l4:l4 + 12])
                data_off = ((frame[l4 + 12] >> 4) & 0x0F) * 4
                if data_off < 20:
                    data_off = 20
                payload_len = max(0, total_len - ihl - data_off)
                flag_byte = frame[l4 + 13]
                for name, bit in (("fin", 0x01), ("syn", 0x02), ("rst", 0x04), ("psh", 0x08), ("ack", 0x10), ("urg", 0x20)):
                    if flag_byte & bit:
                        flags[name] += 1
                ports = (dport, sport) if dst == target else (sport, dport)
                key_port = dport if dst == target else sport
                port_packets[key_port] += 1
                port_bytes[key_port] += orig_len
                if key_port not in port_first or ts < port_first[key_port]:
                    port_first[key_port] = ts
                if key_port not in port_last or ts > port_last[key_port]:
                    port_last[key_port] = ts
                streams.add((min(sport, dport), max(sport, dport), tuple(sorted((bytes(src), bytes(dst))))))
            elif proto == 17 and len(frame) >= l4 + 8:
                proto_counts["udp"] += 1
                sport, dport = struct.unpack("!HH", frame[l4:l4 + 4])
                payload_len = max(0, total_len - ihl - 8)
                key_port = dport if dst == target else sport
                port_packets[key_port] += 1
                port_bytes[key_port] += orig_len
                if key_port not in port_first or ts < port_first[key_port]:
                    port_first[key_port] = ts
                if key_port not in port_last or ts > port_last[key_port]:
                    port_last[key_port] = ts
            elif proto == 1:
                proto_counts["icmp"] += 1
            else:
                proto_counts[f"ip_{proto}"] += 1

    first_ts = min(all_timestamps) if all_timestamps else None
    last_ts = max(all_timestamps) if all_timestamps else None
    target_first = min(target_timestamps) if target_timestamps else None
    target_last = max(target_timestamps) if target_timestamps else None
    duration = (last_ts - first_ts) if first_ts is not None and last_ts is not None else 0.0
    target_duration = (target_last - target_first) if target_first is not None and target_last is not None else 0.0
    gaps = []
    for a, b in zip(target_timestamps, target_timestamps[1:]):
        if b >= a:
            gaps.append(b - a)
    gaps.sort()
    p50 = gaps[len(gaps) // 2] if gaps else None
    p95 = gaps[int(0.95 * (len(gaps) - 1))] if gaps else None

    def iso(ts):
        if ts is None:
            return None
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")

    top_ports = [
        {
            "port": p,
            "packets": port_packets[p],
            "bytes": port_bytes[p],
            "first_ts": iso(port_first.get(p)),
            "last_ts": iso(port_last.get(p)),
        }
        for p, _ in port_packets.most_common(50)
    ]
    return {
        "pcap": path,
        "pcap_bytes": pcap_bytes,
        "pcap_sha256": sha256_file(path),
        "linktype": link,
        "target_ip": target_ip,
        "capture_first_ts": iso(first_ts),
        "capture_last_ts": iso(last_ts),
        "capture_duration_s": round(duration, 6),
        "target_first_ts": iso(target_first),
        "target_last_ts": iso(target_last),
        "target_duration_s": round(target_duration, 6),
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "target_packets": target_packets,
        "target_bytes": target_bytes,
        "src_to_target_packets": src_to_target_packets,
        "src_to_target_bytes": src_to_target_bytes,
        "target_to_src_packets": target_to_src_packets,
        "target_to_src_bytes": target_to_src_bytes,
        "protocols": dict(proto_counts),
        "tcp_flags": dict(flags),
        "unique_destination_ports": len(port_packets),
        "port_packet_entropy_bits": round(entropy(port_packets), 6),
        "tcp_stream_count": len(streams),
        "ports": top_ports,
        "port_first_ts": {str(p): iso(t) for p, t in sorted(port_first.items())},
        "port_last_ts": {str(p): iso(t) for p, t in sorted(port_last.items())},
        "inter_packet_gap_p50_s": p50,
        "inter_packet_gap_p95_s": p95,
        "target_packets_per_s": round(target_packets / target_duration, 6) if target_duration > 0 else None,
        "target_bytes_per_s": round(target_bytes / target_duration, 6) if target_duration > 0 else None,
        "malformed_records": malformed,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", required=True)
    ap.add_argument("--target-ip", default="10.99.42.20")
    ap.add_argument("--out")
    args = ap.parse_args()
    result = parse_pcap(args.pcap, args.target_ip)
    text = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
