#!/usr/bin/env python3
"""
anomaly_extractor.py

Rule-based Log Anomaly Extractor (syslog / auth logs friendly)

Usage examples:
  # Basic run on a sample file
  python src/anomaly_extractor.py /path/to/sample_logs.txt

  # With custom thresholds and outputs
  python src/anomaly_extractor.py /path/to/Linux_2k.log \
    --out-dir outputs \
    --brute-force-threshold 3 \
    --oh-start 23 --oh-end 6 \
    --max-lines 20000

What it does:
 - Streams a log file line-by-line
 - Uses regex to parse timestamps, IPs, and keywords (auth failure, sudo/su)
 - Applies rule-based anomaly detection:
     * repeated failed logins per IP (brute force candidate)
     * sudo/su activity (privilege escalation)
     * out-of-hours activity (configurable hours)
     * unknown users / check-pass lines (probing)
     * optional: flags first-seen IPs (if dataset contains IP)
 - Writes two outputs into `--out-dir`:
     * anomalies.json  (array of dicts)
     * anomalies.csv   (tabular view)
 - Prints a short summary to stdout and logs detailed info

Author: Generated for user's Module 1.1 project
"""

from __future__ import annotations
import re
import sys
import argparse
import json
import csv
import logging
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Iterable, Dict, Any, List, Optional

# -----------------------
# Regexes - tweakable
# -----------------------
# Sample syslog timestamp: "Jun 15 02:04:59"
RE_TS = re.compile(r'^(?P<ts>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})')
# IPv4 capture (naive): 1.2.3.4
RE_IP = re.compile(r'(\b\d{1,3}(?:\.\d{1,3}){3}\b)')
# Auth failure keywords seen in many syslogs
RE_FAIL = re.compile(r'authentication failure|failed password|invalid user|failure;', re.I)
RE_SUCCESS = re.compile(r'accepted password|session opened|login success', re.I)
RE_SUDO = re.compile(r'\bsudo\b|\bsu\b|\bprivilege\b', re.I)
RE_CHECKPASS = re.compile(r'check pass|user unknown', re.I)

# -----------------------
# Helper functions
# -----------------------
def parse_line(line: str) -> Dict[str, Any]:
    """
    Parse a single log line for fields we care about.
    Returns a dict with:
      - raw: original line (stripped)
      - timestamp_str: first timestamp fragment or None
      - ip: first IP found or None
      - flags: boolean flags for fail/success/sudo/checkpass
    """
    raw = line.rstrip('\n')
    ts_m = RE_TS.search(raw)
    ip_m = RE_IP.search(raw)
    return {
        "raw": raw,
        "timestamp_str": ts_m.group("ts") if ts_m else None,
        "ip": ip_m.group(0) if ip_m else None,
        "is_fail": bool(RE_FAIL.search(raw)),
        "is_success": bool(RE_SUCCESS.search(raw)),
        "is_sudo": bool(RE_SUDO.search(raw)),
        "is_checkpass": bool(RE_CHECKPASS.search(raw)),
    }

def parse_hour_from_ts(ts_str: str, year: int = None) -> Optional[int]:
    """
    Parse 'Jun 15 02:04:59' and return hour as int.
    If parse fails, return None.
    Year can be provided to help strptime; otherwise we add current year.
    """
    if not ts_str:
        return None
    try:
        # If year not provided, use current year to avoid parse error around Dec/Jan in some edge cases
        if year is None:
            year = datetime.now().year
        dt = datetime.strptime(f"{ts_str} {year}", "%b %d %H:%M:%S %Y")
        return dt.hour
    except Exception:
        return None

# -----------------------
# Core detection logic
# -----------------------
def detect_anomalies(
    lines: Iterable[str],
    brute_force_threshold: int = 3,
    oh_start: int = 23,
    oh_end: int = 6,
    mark_first_seen_ip_count: int = 5,
    year_hint: Optional[int] = None
) -> List[Dict[str, Any]]:
    """
    lines: iterable of raw log lines
    brute_force_threshold: failures from same IP to mark brute-force candidate
    oh_start, oh_end: out-of-hours interval (e.g., 23..6)
    mark_first_seen_ip_count: if <= this number of seen IPs, mark first-seen IP events
    """
    ip_fail_counts = defaultdict(int)
    seen_ips = set()
    anomalies = []
    line_index = 0

    for line in lines:
        line_index += 1
        item = parse_line(line)
        raw = item["raw"]
        ip = item.get("ip")
        ts_str = item.get("timestamp_str")

        if ip:
            seen_ips.add(ip)

        # 1) Failed logins -> brute force detection (per IP)
        if item.get("is_fail") and ip:
            ip_fail_counts[ip] += 1
            if ip_fail_counts[ip] >= brute_force_threshold:
                anomalies.append({
                    "type": "brute_force_candidate",
                    "ip": ip,
                    "count": int(ip_fail_counts[ip]),
                    "example": raw,
                    "line_index": line_index
                })

        # 2) Privilege escalation via sudo/su
        if item.get("is_sudo"):
            anomalies.append({
                "type": "privilege_activity",
                "ip": ip,
                "example": raw,
                "line_index": line_index
            })

        # 3) check pass / unknown user -> probing / enumeration
        if item.get("is_checkpass"):
            anomalies.append({
                "type": "user_probe",
                "ip": ip,
                "example": raw,
                "line_index": line_index
            })

        # 4) Out of hours activity
        hour = parse_hour_from_ts(ts_str, year_hint)
        if hour is not None:
            # Interpret out-of-hours range which may wrap midnight
            if oh_start <= oh_end:
                is_oh = (hour >= oh_start and hour < oh_end)
            else:
                # e.g., oh_start=23 oh_end=6 -> true if hour >= 23 or hour < 6
                is_oh = (hour >= oh_start or hour < oh_end)
            if is_oh:
                anomalies.append({
                    "type": "out_of_hours",
                    "ip": ip,
                    "hour": int(hour),
                    "example": raw,
                    "line_index": line_index
                })

        # 5) New IP first seen (optional small-sample heuristic)
        # If dataset is small or we are still in first seen IPs, flag first observations
        if ip and len(seen_ips) <= mark_first_seen_ip_count:
            anomalies.append({
                "type": "new_ip_first_seen",
                "ip": ip,
                "example": raw,
                "line_index": line_index
            })

    # Simple deduplication to avoid repeated identical examples in results
    unique = []
    seen_examples = set()
    for a in anomalies:
        ex = a.get("example")
        if ex not in seen_examples:
            unique.append(a)
            seen_examples.add(ex)
    return unique

# -----------------------
# I/O helpers
# -----------------------
def write_outputs(
    anomalies: List[Dict[str, Any]],
    out_dir: Path,
    json_name: str = "anomalies.json",
    csv_name: str = "anomalies.csv"
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / json_name
    csv_path = out_dir / csv_name

    # JSON
    with json_path.open("w", encoding="utf-8") as fj:
        json.dump(anomalies, fj, indent=2, ensure_ascii=False)

    # CSV (flatten keys consistently)
    fieldnames = ["type", "ip", "count", "hour", "example", "line_index"]
    with csv_path.open("w", newline="", encoding="utf-8") as fc:
        writer = csv.DictWriter(fc, fieldnames=fieldnames)
        writer.writeheader()
        for a in anomalies:
            writer.writerow({
                "type": a.get("type", ""),
                "ip": a.get("ip", "") or "",
                "count": a.get("count", "") or "",
                "hour": a.get("hour", "") or "",
                "example": a.get("example", "") or "",
                "line_index": a.get("line_index", "") or ""
            })

# -----------------------
# CLI and main
# -----------------------
def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Rule-based Log Anomaly Extractor (syslog-friendly)."
    )
    p.add_argument("input_file", help="Path to the log file to analyze (text file).")
    p.add_argument("--out-dir", default="outputs", help="Directory for anomalies.json/.csv (default: outputs)")
    p.add_argument("--brute-force-threshold", type=int, default=3,
                   help="Number of failed attempts from same IP to mark brute-force candidate (default: 3)")
    p.add_argument("--oh-start", type=int, default=23,
                   help="Out-of-hours start hour (inclusive). Default 23 (11 PM).")
    p.add_argument("--oh-end", type=int, default=6,
                   help="Out-of-hours end hour (exclusive). Default 6 (6 AM).")
    p.add_argument("--mark-first-seen-count", type=int, default=5,
                   help="Flag first-seen IPs while seen IP count is <= this number (small-sample heuristic). Set 0 to disable.")
    p.add_argument("--max-lines", type=int, default=0,
                   help="If >0, only read this many lines from input (useful for testing). Default 0 -> read all.")
    p.add_argument("--year-hint", type=int, default=0,
                   help="Optional year to append when parsing timestamps (helps parsing). Default 0 -> use current year.")
    p.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"],
                   help="Logging level (default: INFO).")
    return p

def main(argv=None):
    args = build_arg_parser().parse_args(argv)
    logging.basicConfig(level=getattr(logging, args.log_level),
                        format="%(asctime)s [%(levelname)s] %(message)s")
    in_path = Path(args.input_file)
    if not in_path.exists():
        logging.error("Input file not found: %s", in_path)
        sys.exit(2)

    max_lines = args.max_lines if args.max_lines and args.max_lines > 0 else None
    out_dir = Path(args.out_dir)

    logging.info("Starting anomaly extraction")
    logging.info("Input: %s", in_path)
    logging.info("Output dir: %s", out_dir)
    logging.info("Brute-force threshold: %d", args.brute_force_threshold)
    logging.info("Out-of-hours interval: %02d -> %02d", args.oh_start, args.oh_end)
    if args.year_hint:
        year_hint = int(args.year_hint)
        logging.info("Using year hint: %d", year_hint)
    else:
        year_hint = None

    # Stream file lines
    def line_generator():
        with in_path.open("r", errors="ignore", encoding="utf-8") as fh:
            for i, line in enumerate(fh, start=1):
                yield line
                if max_lines and i >= max_lines:
                    break

    anomalies = detect_anomalies(
        line_generator(),
        brute_force_threshold=args.brute_force_threshold,
        oh_start=args.oh_start,
        oh_end=args.oh_end,
        mark_first_seen_ip_count=(args.mark_first_seen_count if args.mark_first_seen_count > 0 else 0),
        year_hint=year_hint
    )

    write_outputs(anomalies, out_dir)
    logging.info("Done. Total anomalies detected (after dedupe): %d", len(anomalies))
    logging.info("Wrote files: %s, %s", out_dir / "anomalies.json", out_dir / "anomalies.csv")

    # Print short summary to stdout for quick review
    print("\n=== SUMMARY ===")
    print(f"Input file: {in_path}")
    print(f"Anomalies detected: {len(anomalies)}")
    print(f"Outputs written to: {out_dir.resolve()}")
    print("================\n")

if __name__ == "__main__":
    main()
