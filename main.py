import os
from datetime import datetime

from analyzer import ThreatAnalyzer
from algorithms import format_attack_chain

# ANSI color codes for terminal output
RESET = "\033[0m"
BOLD = "\033[1m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
GREEN = "\033[92m"

SEVERITY_COLORS = {
    "CRITICAL": RED,
    "HIGH": YELLOW,
    "MEDIUM": CYAN,
    "LOW": GREEN,
}


def color_text(text, color):
    return f"{color}{text}{RESET}"


def severity_badge(severity):
    color = SEVERITY_COLORS.get(severity, "")
    return color_text(f"[{severity}]".ljust(10), BOLD + color)


def print_menu():
    print("\n" + "=" * 62)
    print(color_text("  CYBERSECURITY LOG ANALYZER & THREAT TRIAGE SYSTEM", BOLD + CYAN))
    print("=" * 62)
    print("  1. Run Recursive Log Scan & Ingestion")
    print("  2. View Ranked Threat Triage Table (Merge Sort)")
    print("  3. Search Alert by Event ID (Binary Search)")
    print("  4. Trace Suspicious IP Attack Chain (Recursion)")
    print("  5. View NumPy Statistical & Anomaly Report")
    print("  6. Simulate Live Attack Burst")
    print("  7. Exit")
    print("=" * 62)


def has_data(analyzer):
    if not analyzer.events:
        print(color_text("\n[!] No logs loaded yet. Please run Option 1 first.", YELLOW))
        return False
    return True


def print_event_table(events, title):
    print("\n" + color_text(title, BOLD + CYAN))
    print("-" * 108)
    print(f"{'Rank':<5} {'Event ID':<10} {'Severity':<10} {'Score':>6}  {'IP Address':<16} {'Timestamp':<20} {'Summary'}")
    print("-" * 108)

    for rank, event in enumerate(events, start=1):
        badge = severity_badge(event.severity)
        print(
            f"{rank:<5} {event.event_id:<10} {badge} {event.risk_score:>6.1f}  "
            f"{event.ip_address:<16} {event.timestamp:<20} {event.get_summary()}"
        )
    print("-" * 108)


# Option 1: Scan a folder recursively OR load a single custom .log file
def run_scan(analyzer, current_dir):
    print("\nTip: Enter a folder path (for recursive scan) or a single .log file path.")
    print("     You can also drag-and-drop a file or folder directly into this terminal.")
    entered = input(f"Path [default: {current_dir}]: ").strip()
    if entered.startswith("& "):
        entered = entered[2:].strip()
    entered = entered.strip('"').strip("'")
    target_path = entered if entered else current_dir

    print("\n" + color_text("--- LOG SCAN & INGESTION ---", BOLD + CYAN))
    try:
        summary = analyzer.ingest_directory(target_path)
    except FileNotFoundError as err:
        print(color_text(f"[ERROR] {err}", RED))
        return current_dir

    print("\n--- INGESTION SUMMARY ---")
    print(f"  Log Files Found      : {summary['files_scanned']}")
    print(f"  Total Lines Read     : {summary['total_lines']}")
    print(f"  Valid Events Loaded  : {color_text(summary['valid_count'], GREEN)}")
    print(f"  Malformed Rejected   : {color_text(summary['malformed_count'], RED)}")
    print(f"  Unique Source IPs    : {summary['unique_ips']}")
    print(f"  Blacklisted IP Hits  : {color_text(summary['blacklisted_hits'], YELLOW)}")

    if summary["valid_count"] == 0:
        print(color_text("\n[i] Expected log line format (pipe-separated):", CYAN))
        print("    EVENT_ID|YYYY-MM-DD HH:MM:SS|IP|LOGIN|username|SUCCESS/FAILURE|streak")
        print("    EVENT_ID|YYYY-MM-DD HH:MM:SS|IP|FIREWALL|port|TCP/UDP/ICMP|ALLOW/BLOCK/DROP/DENY")
        print("    EVENT_ID|YYYY-MM-DD HH:MM:SS|IP|FILE_ACCESS|/path|LOW/MEDIUM/HIGH/CRITICAL|True/False")

    if summary["malformed_details"]:
        print(color_text("\nRejected Malformed Lines:", YELLOW))
        for path, line_num, text in summary["malformed_details"]:
            print(f"  - {os.path.basename(path)} (line {line_num}): {text}")

    return target_path


# Option 2: Display ranked threat table
def show_triage_table(analyzer):
    if not has_data(analyzer):
        return

    choice = input("\nFilter by severity (CRITICAL/HIGH/MEDIUM/LOW) or press Enter for Top 20: ").strip().upper()
    if choice and choice not in SEVERITY_COLORS:
        print(color_text(f"[!] Unknown severity '{choice}'.", YELLOW))
        return

    events = analyzer.get_ranked_events(severity_filter=choice if choice else None, limit=20)
    if not events:
        print(color_text(f"\n[i] No events found for severity '{choice}'.", CYAN))
        return

    title = f"THREAT TRIAGE TABLE - {choice}" if choice else f"THREAT TRIAGE TABLE - TOP {len(events)}"
    print_event_table(events, title)


# Option 3: Binary search by Event ID
def search_by_id(analyzer):
    if not has_data(analyzer):
        return

    target_id = input("\nEnter Event ID (e.g. EVT-0042): ").strip()
    if not target_id:
        print(color_text("[!] Event ID cannot be empty.", YELLOW))
        return

    event, steps = analyzer.find_event_by_id(target_id)
    print(f"\nBinary Search checked {len(analyzer.events)} events in {color_text(steps, BOLD + CYAN)} step(s).")

    if event is None:
        print(color_text(f"[NOT FOUND] No alert with ID '{target_id}'.", RED))
        return

    bl_tag = color_text(" [BLACKLISTED]", RED) if event.ip_address in analyzer.blacklisted_ips else ""
    print("-" * 62)
    print(f"  Event ID   : {event.event_id}")
    print(f"  Severity   : {severity_badge(event.severity)}")
    print(f"  Risk Score : {event.risk_score}")
    print(f"  Status     : {event.status}")
    print(f"  Timestamp  : {event.timestamp}")
    print(f"  Source IP  : {event.ip_address}{bl_tag}")
    print(f"  Summary    : {event.get_summary()}")
    print("-" * 62)


# Option 4: Recursive attack-chain trace for an IP
def trace_suspicious_ip(analyzer):
    if not has_data(analyzer):
        return

    suspicious = analyzer.get_suspicious_ips()
    if suspicious:
        print(color_text("\nSuspicious / High-Failure IPs:", BOLD + CYAN))
        for ip, failures, is_bl in suspicious[:6]:
            tag = color_text(" [BLACKLISTED]", RED) if is_bl else ""
            print(f"  - {ip:<16} (failures/blocks: {failures}){tag}")

    default_ip = suspicious[0][0] if suspicious else ""
    prompt = f"\nEnter IP to trace [default: {default_ip}]: " if default_ip else "\nEnter IP to trace: "
    entered = input(prompt).strip()
    target_ip = entered if entered else default_ip

    if target_ip not in analyzer.ip_records:
        print(color_text(f"[i] No events recorded for IP '{target_ip}'.", YELLOW))
        return

    chain = analyzer.trace_ip(target_ip)
    info = analyzer.ip_records[target_ip]
    bl_tag = color_text(" [BLACKLISTED]", RED) if target_ip in analyzer.blacklisted_ips else ""

    print("\n" + color_text(f"ATTACK CHAIN TRACE FOR {target_ip}", BOLD + CYAN) + bl_tag)
    print(f"Total Events: {len(info['events'])} | Failure/Block Events: {info['failure_count']}")
    print("Escalation Path: " + color_text(format_attack_chain(chain), BOLD + YELLOW))

    if len(chain) >= 2:
        print("\nStage Breakdown:")
        for idx, (stage, event) in enumerate(chain, start=1):
            print(f"  {idx}. {stage} {severity_badge(event.severity)} (Risk: {event.risk_score})")
            print(f"     Time    : {event.timestamp}")
            print(f"     Evidence: {event.get_summary()}")


# Option 5: NumPy statistics and anomaly report
def show_numpy_report(analyzer):
    if not has_data(analyzer):
        return

    stats = analyzer.compute_statistics()
    print("\n--- NUMPY STATISTICAL & ANOMALY REPORT ---")
    print(f"  Events Analyzed     : {stats['count']}")
    print(f"  Mean Risk Score     : {stats['mean']}")
    print(f"  Median Risk Score   : {stats['median']}")
    print(f"  Standard Deviation  : {stats['std']}")
    print(f"  Min / Max Score     : {stats['min']} / {stats['max']}")
    print(f"  Z-Score Threshold   : > {stats['z_threshold']}")
    print(f"  Anomalies Flagged   : {color_text(len(stats['anomalies']), RED)}")

    print("\n--- PER-IP FAILURE FREQUENCY (NUMPY) ---")
    print(f"  Mean Failures/IP    : {stats['ip_fail_mean']}")
    print(f"  Failure Std Dev     : {stats['ip_fail_std']}")
    print(f"  Max Failures/IP     : {stats['ip_fail_max']}")
    if stats["ip_fail_anomalies"]:
        print(color_text("  Anomalous IPs (Z-score > 1.5):", RED))
        for ip, fail_count, ip_z in stats["ip_fail_anomalies"]:
            print(f"    - {ip:<16} failures={fail_count}, Z-score={ip_z:.2f}")
    else:
        print(color_text("  Anomalous IPs       : None above threshold", GREEN))

    if not stats["anomalies"]:
        print(color_text("\n[i] No statistical anomalies detected.", GREEN))
        return

    print(color_text("\nFlagged Anomaly Events (Z-score > 1.5):", BOLD + RED))
    print("-" * 104)
    print(f"{'Event ID':<10} {'Severity':<10} {'Score':>6}  {'Z-Score':>7}  {'IP Address':<16} {'Summary'}")
    print("-" * 104)
    for event, z_val in stats["anomalies"][:20]:
        print(
            f"{event.event_id:<10} {severity_badge(event.severity)} {event.risk_score:>6.1f}  "
            f"{z_val:>7.2f}  {event.ip_address:<16} {event.get_summary()}"
        )
    print("-" * 104)


# Option 6: Append 5 live attack events and re-scan
def simulate_live_attack(analyzer, target_dir):
    # If the user previously scanned a single file, inject into its parent folder
    base_dir = os.path.dirname(target_dir) if os.path.isfile(target_dir) else target_dir
    if not base_dir or not os.path.isdir(base_dir):
        base_dir = "sample_logs"
    if not os.path.isdir(base_dir):
        print(color_text(f"\n[!] Folder '{base_dir}' not found. Run generate_sample_logs.py first.", RED))
        return

    burst_file = os.path.join(base_dir, "live_burst.log")

    # Find the next unused EVT number
    next_num = 901
    for event in analyzer.events:
        if event.event_id.startswith("EVT-"):
            part = event.event_id[4:]
            if part.isdigit() and int(part) >= next_num:
                next_num = int(part) + 1

    live_ip = "91.240.118.172"  # Known blacklisted IP
    now_prefix = datetime.now().strftime("%Y-%m-%d %H:%M")

    new_ids = [f"EVT-{next_num + i:04d}" for i in range(5)]
    burst_lines = [
        f"{new_ids[0]}|{now_prefix}:05|{live_ip}|FIREWALL|4444|TCP|ALLOW",
        f"{new_ids[1]}|{now_prefix}:12|{live_ip}|LOGIN|root|FAILURE|9",
        f"{new_ids[2]}|{now_prefix}:18|{live_ip}|LOGIN|root|FAILURE|10",
        f"{new_ids[3]}|{now_prefix}:24|{live_ip}|FILE_ACCESS|/secrets/api_keys.env|CRITICAL|False",
        f"{new_ids[4]}|{now_prefix}:31|{live_ip}|FILE_ACCESS|/database/users_dump.sql|CRITICAL|False",
    ]

    with open(burst_file, "a", encoding="utf-8") as f:
        f.write("\n".join(burst_lines) + "\n")

    print(color_text(f"\n[LIVE ATTACK] Added 5 critical events to {burst_file}. Re-scanning...", BOLD + RED))
    analyzer.ingest_directory(base_dir)

    new_events = []
    for eid in new_ids:
        found, _ = analyzer.find_event_by_id(eid)
        if found is not None:
            new_events.append(found)

    print_event_table(new_events, f"NEW LIVE CRITICAL THREATS FROM BLACKLISTED IP {live_ip}")


def main():
    if os.name == "nt":
        os.system("color")

    analyzer = ThreatAnalyzer()
    log_dir = "sample_logs"

    while True:
        print_menu()
        choice = input("\nSelect an option (1-7): ").strip()

        if choice == "1":
            log_dir = run_scan(analyzer, log_dir)
        elif choice == "2":
            show_triage_table(analyzer)
        elif choice == "3":
            search_by_id(analyzer)
        elif choice == "4":
            trace_suspicious_ip(analyzer)
        elif choice == "5":
            show_numpy_report(analyzer)
        elif choice == "6":
            simulate_live_attack(analyzer, log_dir)
        elif choice == "7":
            print(color_text("\nGoodbye!", GREEN))
            break
        else:
            print(color_text("[!] Invalid choice. Please enter 1 to 7.", YELLOW))


if __name__ == "__main__":
    main()