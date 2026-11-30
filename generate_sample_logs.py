import os
import random


# Helper to format a November 2026 timestamp string
def make_timestamp(day, hour, minute, second):
    return f"2026-11-{day:02d} {hour:02d}:{minute:02d}:{second:02d}"


def generate_sample_dataset(base_dir="sample_logs"):
    auth_dir = os.path.join(base_dir, "2026", "nov", "auth")
    fw_dir = os.path.join(base_dir, "2026", "nov", "firewall")
    db_dir = os.path.join(base_dir, "2026", "nov", "database")

    os.makedirs(auth_dir, exist_ok=True)
    os.makedirs(fw_dir, exist_ok=True)
    os.makedirs(db_dir, exist_ok=True)

    # Remove old live burst file if it exists
    live_burst_file = os.path.join(base_dir, "live_burst.log")
    if os.path.isfile(live_burst_file):
        os.remove(live_burst_file)

    auth_lines = []
    fw_lines = []
    db_lines = []
    event_num = 1

    users = ["alice", "bob", "charlie", "diana", "eric", "fatima", "george", "hana", "imran", "nadia"]
    internal_ips = [
        "10.10.1.15", "10.10.1.22", "10.10.2.34", "10.10.2.48",
        "192.168.10.11", "192.168.10.27", "192.168.20.42", "192.168.20.65",
    ]
    blacklisted_pool = [
        "185.220.101.45",
        "45.133.1.99",
        "91.240.118.172",
        "198.51.100.23",
        "203.0.113.77",
    ]
    normal_ports = [443, 80, 53, 8080]
    scan_port_pool = [22, 23, 445, 1433, 3306, 3389, 5432]
    normal_files = [
        ("/docs/handbook.pdf", "LOW"),
        ("/reports/q3_summary.xlsx", "MEDIUM"),
        ("/app/config.json", "LOW"),
        ("/engineering/architecture.md", "LOW"),
        ("/hr/benefits_guide.pdf", "MEDIUM"),
    ]
    sensitive_files = [
        ("/finance/payroll.csv", "HIGH"),
        ("/hr/employee_salaries.xlsx", "HIGH"),
        ("/secrets/db_credentials.env", "CRITICAL"),
        ("/admin/backup_keys.pem", "CRITICAL"),
    ]

    # Pick random attacker IPs and random counts each run
    attacker_ip = random.choice(blacklisted_pool)
    secondary_ip = f"172.{random.randint(16, 99)}.{random.randint(1, 250)}.{random.randint(2, 250)}"

    normal_auth_count = random.randint(30, 50)
    normal_fw_count = random.randint(35, 55)
    normal_db_count = random.randint(35, 55)
    brute_force_count = random.randint(5, 9)
    secondary_fail_count = random.randint(4, 7)

    # Random hour for the main multi-stage attack so stages stay in chronological order
    attack_day = random.randint(15, 25)
    attack_hour = random.randint(1, 22)

    # --- 1. AUTH LOGS ---
    for _ in range(normal_auth_count):
        user = random.choice(users)
        ip = random.choice(internal_ips)
        ts = make_timestamp(random.randint(1, 14), random.randint(8, 20), random.randint(0, 59), random.randint(0, 59))
        # Small chance of a normal user mistyping their password once
        if random.random() < 0.08:
            auth_lines.append(f"EVT-{event_num:04d}|{ts}|{ip}|LOGIN|{user}|FAILURE|1")
        else:
            auth_lines.append(f"EVT-{event_num:04d}|{ts}|{ip}|LOGIN|{user}|SUCCESS|0")
        event_num += 1

    # Primary attacker Stage 2: Random number of failed logins (minute 12)
    target_admin = random.choice(["admin", "root", "sysadmin"])
    for streak in range(1, brute_force_count + 1):
        ts = make_timestamp(attack_day, attack_hour, 12, streak * 5)
        auth_lines.append(f"EVT-{event_num:04d}|{ts}|{attacker_ip}|LOGIN|{target_admin}|FAILURE|{streak}")
        event_num += 1

    # Primary attacker Stage 3: Compromised login after brute force (minute 14)
    ts = make_timestamp(attack_day, attack_hour, 14, 20)
    auth_lines.append(f"EVT-{event_num:04d}|{ts}|{attacker_ip}|LOGIN|{target_admin}|SUCCESS|{brute_force_count}")
    event_num += 1

    # Secondary attacker: Brute-force burst
    sec_day = random.randint(15, 25)
    sec_hour = random.randint(0, 23)
    for streak in range(1, secondary_fail_count + 1):
        ts = make_timestamp(sec_day, sec_hour, 30, streak * 6)
        auth_lines.append(f"EVT-{event_num:04d}|{ts}|{secondary_ip}|LOGIN|dbadmin|FAILURE|{streak}")
        event_num += 1

    # --- 2. FIREWALL LOGS ---
    for _ in range(normal_fw_count):
        ip = random.choice(internal_ips)
        port = random.choice(normal_ports)
        proto = "UDP" if port == 53 else "TCP"
        action = "BLOCK" if (port == 8080 and random.random() < 0.2) else "ALLOW"
        ts = make_timestamp(random.randint(1, 14), random.randint(8, 20), random.randint(0, 59), random.randint(0, 59))
        fw_lines.append(f"EVT-{event_num:04d}|{ts}|{ip}|FIREWALL|{port}|{proto}|{action}")
        event_num += 1

    # Primary attacker Stage 1: Random firewall port scans (minute 10 - happens BEFORE Stage 2)
    chosen_ports = random.sample(scan_port_pool, random.randint(2, 4))
    for idx, port in enumerate(chosen_ports):
        action = random.choice(["BLOCK", "DROP", "DENY"])
        ts = make_timestamp(attack_day, attack_hour, 10, 5 + idx * 8)
        fw_lines.append(f"EVT-{event_num:04d}|{ts}|{attacker_ip}|FIREWALL|{port}|TCP|{action}")
        event_num += 1

    # Secondary attacker firewall probe
    ts = make_timestamp(sec_day, sec_hour, 29, 45)
    fw_lines.append(f"EVT-{event_num:04d}|{ts}|{secondary_ip}|FIREWALL|3306|TCP|BLOCK")
    event_num += 1

    # --- 3. DATABASE / FILE ACCESS LOGS ---
    for _ in range(normal_db_count):
        ip = random.choice(internal_ips)
        fpath, level = random.choice(normal_files)
        ts = make_timestamp(random.randint(1, 14), random.randint(8, 20), random.randint(0, 59), random.randint(0, 59))
        db_lines.append(f"EVT-{event_num:04d}|{ts}|{ip}|FILE_ACCESS|{fpath}|{level}|True")
        event_num += 1

    # Primary attacker Stage 3: Unauthorized sensitive file access (minute 15 - happens AFTER Stage 2)
    stolen_file, stolen_level = random.choice(sensitive_files)
    ts = make_timestamp(attack_day, attack_hour, 15, random.randint(10, 50))
    db_lines.append(f"EVT-{event_num:04d}|{ts}|{attacker_ip}|FILE_ACCESS|{stolen_file}|{stolen_level}|False")
    event_num += 1

    # --- 4. RANDOM MALFORMED LINES (3 to 7 broken entries) ---
    malformed_pool = [
        ("auth", "EVT-BAD1|2026-11-15 09:00:00|999.168.1.50|LOGIN|jdoe|FAILURE|2"),
        ("auth", "EVT-BAD2|2026-13-45 99:99:99|10.10.1.15|LOGIN|alice|SUCCESS|0"),
        ("auth", "EVT-BAD3|2026-11-16 10:05:00|10.10.1.22|LOGIN|bob|FAILURE|abc"),
        ("fw", "EVT-BAD4|2026-11-15 11:15:00|192.168.10.11|FIREWALL|99999|TCP|BLOCK"),
        ("fw", "EVT-BAD5|2026-11-17 12:30:00|192.168.10.27|FIREWALL|80|HTTP|ALLOW"),
        ("db", "EVT-BAD6|2026-11-15 14:22:10|10.10.2.34|UNKNOWN_TYPE|extra|field|invalid"),
        ("db", "EVT-BAD7|2026-11-18 16:40:00|10.10.2.48|FILE_ACCESS|/data.csv|HIGH|maybe"),
        ("db", "CORRUPTED_LINE_WITH_MISSING_COLUMNS|2026-11-19"),
    ]

    bad_count = random.randint(3, 7)
    for target, bad_line in random.sample(malformed_pool, bad_count):
        if target == "auth":
            auth_lines.append(bad_line)
        elif target == "fw":
            fw_lines.append(bad_line)
        else:
            db_lines.append(bad_line)

    # Write all three log files
    files_to_write = [
        (os.path.join(auth_dir, "auth_events.log"), auth_lines),
        (os.path.join(fw_dir, "firewall_edge.log"), fw_lines),
        (os.path.join(db_dir, "db_access.log"), db_lines),
    ]

    for path, lines in files_to_write:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")

    total = len(auth_lines) + len(fw_lines) + len(db_lines)
    valid = total - bad_count
    print(f"Random sample logs generated in '{base_dir}/'")
    print(f"Total lines: {total} (Valid: {valid}, Malformed: {bad_count})")
    print(f"Seeded multi-stage attacker IP: {attacker_ip}")


if __name__ == "__main__":
    generate_sample_dataset()