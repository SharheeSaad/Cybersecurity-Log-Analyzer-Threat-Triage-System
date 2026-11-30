import os
from models import (
    LoginAttempt,
    FirewallAlert,
    FileAccessEvent,
    is_valid_ipv4,
    is_valid_timestamp,
)


# Recursive function to find all .log files inside nested folders
def scan_log_directory(folder_path, depth=0):
    if not os.path.isdir(folder_path):
        raise FileNotFoundError(f"Folder not found: {folder_path}")

    if depth == 0:
        root_name = os.path.basename(os.path.abspath(folder_path))
        print(f"[ROOT] {root_name}/")

    log_files = []
    indent = "  " * depth + "|-- "

    for item in os.listdir(folder_path):
        full_path = os.path.join(folder_path, item)

        # Recursive case: if item is a subfolder, scan inside it
        if os.path.isdir(full_path):
            print(f"{indent}[DIR] {item}/")
            nested_files = scan_log_directory(full_path, depth + 1)
            log_files.extend(nested_files)
        # Base case: if item is a .log file, add it to the list
        elif item.lower().endswith(".log"):
            print(f"{indent}[LOG] {item}")
            log_files.append(full_path)

    return log_files


# Validates one raw log line and returns an immutable tuple (or None if invalid)
def parse_log_line(raw_line):
    line = raw_line.strip()
    if not line or line.startswith("#"):
        return None

    parts = [p.strip() for p in line.split("|")]
    if len(parts) != 7 or not all(parts):
        return None

    event_id, timestamp, ip_address, event_type, f1, f2, f3 = parts

    if " " in event_id:
        return None
    if not is_valid_timestamp(timestamp):
        return None
    if not is_valid_ipv4(ip_address):
        return None

    event_type = event_type.upper()

    if event_type == "LOGIN":
        username = f1
        outcome = "FAILURE" if f2.upper() == "FAILED" else f2.upper()
        if outcome not in LoginAttempt.VALID_OUTCOMES or not f3.isdigit():
            return None
        return (event_id, timestamp, ip_address, "LOGIN", username, outcome, int(f3))

    elif event_type == "FIREWALL":
        if not f1.isdigit():
            return None
        port = int(f1)
        protocol = f2.upper()
        action = f3.upper()
        if port < 1 or port > 65535:
            return None
        if protocol not in FirewallAlert.VALID_PROTOCOLS:
            return None
        if action not in FirewallAlert.VALID_ACTIONS:
            return None
        return (event_id, timestamp, ip_address, "FIREWALL", port, protocol, action)

    elif event_type == "FILE_ACCESS":
        file_path = f1
        sensitivity = f2.upper()
        auth_text = f3.upper()

        if sensitivity not in FileAccessEvent.VALID_LEVELS:
            return None
        if auth_text in ("TRUE", "1", "YES"):
            authorized = True
        elif auth_text in ("FALSE", "0", "NO"):
            authorized = False
        else:
            return None

        return (event_id, timestamp, ip_address, "FILE_ACCESS", file_path, sensitivity, authorized)

    return None