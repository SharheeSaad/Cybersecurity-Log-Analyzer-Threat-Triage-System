import os

import numpy as np

from models import LoginAttempt, FirewallAlert, FileAccessEvent
from log_parser import scan_log_directory, parse_log_line
from algorithms import merge_sort_events, binary_search_by_id, trace_attack_chain


class ThreatAnalyzer:
    # Known malicious IPs stored in a set for O(1) lookup
    DEFAULT_BLACKLIST = {
        "185.220.101.45",
        "45.133.1.99",
        "91.240.118.172",
        "198.51.100.23",
        "203.0.113.77",
    }
    ANOMALY_Z_THRESHOLD = 1.5

    def __init__(self, blacklisted_ips=None):
        if blacklisted_ips is not None:
            self.blacklisted_ips = set(blacklisted_ips)
        else:
            self.blacklisted_ips = set(self.DEFAULT_BLACKLIST)

        self.ip_records = {}       # dict: ip -> {"failure_count": int, "events": list}
        self.sorted_by_id = []     # list of SecurityEvent objects sorted ascending by event_id
        self.events = []           # list of SecurityEvent objects
        self.scanned_files = []
        self.total_lines = 0
        self.malformed_count = 0
        self.malformed_details = []

    def reset(self):
        self.ip_records.clear()
        self.sorted_by_id.clear()
        self.events.clear()
        self.scanned_files.clear()
        self.malformed_details.clear()
        self.total_lines = 0
        self.malformed_count = 0

    # Converts a validated tuple into the matching SecurityEvent subclass
    def create_event(self, record):
        event_id, timestamp, ip, event_type, f1, f2, f3 = record

        if event_type == "LOGIN":
            return LoginAttempt(event_id, timestamp, ip, f1, f2, f3)
        elif event_type == "FIREWALL":
            return FirewallAlert(event_id, timestamp, ip, f1, f2, f3)
        elif event_type == "FILE_ACCESS":
            return FileAccessEvent(event_id, timestamp, ip, f1, f2, f3)
        raise ValueError(f"Unknown event type: {event_type}")

    # Scans a folder recursively (or loads a single .log file), validates lines, and indexes by IP
    def ingest_directory(self, folder_path):
        if not os.path.exists(folder_path):
            raise FileNotFoundError(f"Path not found: {folder_path}")

        self.reset()

        if os.path.isfile(folder_path):
            print(f"[FILE] {os.path.basename(folder_path)}")
            self.scanned_files = [folder_path]
        else:
            self.scanned_files = scan_log_directory(folder_path)

        blacklisted_hits = 0

        for file_path in self.scanned_files:
            with open(file_path, "r", encoding="utf-8") as file:
                for line_num, raw_line in enumerate(file, start=1):
                    line = raw_line.strip()
                    if not line or line.startswith("#"):
                        continue

                    self.total_lines += 1
                    try:
                        record = parse_log_line(line)
                        event = self.create_event(record) if record is not None else None
                    except ValueError:
                        event = None

                    if event is None:
                        self.malformed_count += 1
                        self.malformed_details.append((file_path, line_num, line))
                        continue

                    # O(1) blacklist check using a set
                    if event.ip_address in self.blacklisted_ips:
                        blacklisted_hits += 1
                        event.risk_score = min(100, event.risk_score + 15)

                    event.update_status()

                    # Track per-IP failure counts and events using a dictionary
                    ip = event.ip_address
                    if ip not in self.ip_records:
                        self.ip_records[ip] = {"failure_count": 0, "events": []}

                    if event.is_failure():
                        self.ip_records[ip]["failure_count"] += 1

                    self.ip_records[ip]["events"].append(event)
                    self.events.append(event)

        # Sort each IP's events chronologically using custom Merge Sort
        for ip in self.ip_records:
            self.ip_records[ip]["events"] = merge_sort_events(
                self.ip_records[ip]["events"], key_name="timestamp", descending=False
            )

        self.sorted_by_id = merge_sort_events(
            self.events, key_name="event_id", descending=False
        )

        return {
            "files_scanned": len(self.scanned_files),
            "total_lines": self.total_lines,
            "valid_count": len(self.events),
            "malformed_count": self.malformed_count,
            "malformed_details": self.malformed_details,
            "unique_ips": len(self.ip_records),
            "blacklisted_hits": blacklisted_hits,
        }

    # Returns events ranked from highest to lowest risk using custom Merge Sort
    def get_ranked_events(self, severity_filter=None, limit=20):
        ranked = merge_sort_events(self.events, key_name="risk_score", descending=True)

        if severity_filter:
            target = severity_filter.strip().upper()
            ranked = [e for e in ranked if e.severity == target]

        if limit is not None:
            return ranked[:limit]
        return ranked

    # Runs custom Binary Search on pre-sorted events
    def find_event_by_id(self, target_id):
        return binary_search_by_id(self.sorted_by_id, target_id)

    # Runs the recursive attack-chain tracer on one IP's chronological events
    def trace_ip(self, ip_address):
        ip = ip_address.strip()
        if ip not in self.ip_records:
            return []
        return trace_attack_chain(self.ip_records[ip]["events"])

    # Returns blacklisted or high-failure IPs (blacklisted listed first)
    def get_suspicious_ips(self):
        blacklisted_list = []
        high_failure_list = []

        for ip, data in self.ip_records.items():
            failures = data["failure_count"]
            if ip in self.blacklisted_ips:
                blacklisted_list.append((ip, failures, True))
            elif failures >= 3:
                high_failure_list.append((ip, failures, False))

        return blacklisted_list + high_failure_list

    # Computes NumPy stats and flags anomalies where Z-score > 1.5
    def compute_statistics(self):
        if not self.events:
            return {
                "count": 0,
                "mean": 0.0,
                "median": 0.0,
                "std": 0.0,
                "min": 0.0,
                "max": 0.0,
                "z_threshold": self.ANOMALY_Z_THRESHOLD,
                "anomalies": [],
                "ip_fail_mean": 0.0,
                "ip_fail_std": 0.0,
                "ip_fail_max": 0.0,
                "ip_fail_anomalies": [],
            }

        ranked = merge_sort_events(self.events, key_name="risk_score", descending=True)
        scores = np.array([e.risk_score for e in ranked], dtype=float)

        mean_val = float(np.mean(scores))
        median_val = float(np.median(scores))
        std_val = float(np.std(scores))
        min_val = float(np.min(scores))
        max_val = float(np.max(scores))

        anomalies = []
        if std_val > 0:
            z_scores = (scores - mean_val) / std_val
            for event, z in zip(ranked, z_scores):
                if z > self.ANOMALY_Z_THRESHOLD:
                    anomalies.append((event, round(float(z), 2)))

        ip_names = list(self.ip_records.keys())
        ip_fail_counts = np.array(
            [self.ip_records[ip]["failure_count"] for ip in ip_names], dtype=float
        )
        ip_fail_mean = float(np.mean(ip_fail_counts))
        ip_fail_std = float(np.std(ip_fail_counts))
        ip_fail_max = float(np.max(ip_fail_counts))

        ip_fail_anomalies = []
        if ip_fail_std > 0:
            ip_z_scores = (ip_fail_counts - ip_fail_mean) / ip_fail_std
            for ip, count, z in zip(ip_names, ip_fail_counts, ip_z_scores):
                if z > self.ANOMALY_Z_THRESHOLD:
                    ip_fail_anomalies.append((ip, int(count), round(float(z), 2)))

        return {
            "count": len(ranked),
            "mean": round(mean_val, 2),
            "median": round(median_val, 2),
            "std": round(std_val, 2),
            "min": round(min_val, 2),
            "max": round(max_val, 2),
            "z_threshold": self.ANOMALY_Z_THRESHOLD,
            "anomalies": anomalies,
            "ip_fail_mean": round(ip_fail_mean, 2),
            "ip_fail_std": round(ip_fail_std, 2),
            "ip_fail_max": round(ip_fail_max, 2),
            "ip_fail_anomalies": ip_fail_anomalies,
        }