from models import LoginAttempt, FirewallAlert, FileAccessEvent


# Helper to pick which attribute Merge Sort compares
def get_sort_value(event, key_name):
    if key_name == "risk_score":
        return event.risk_score
    elif key_name == "event_id":
        return event.event_id
    elif key_name == "timestamp":
        return (event.timestamp, event.event_id)
    raise ValueError(f"Unknown sort key: {key_name}")


# Merges two sorted lists into one sorted list
def merge_lists(left, right, key_name, descending):
    merged = []
    i = 0
    j = 0

    while i < len(left) and j < len(right):
        left_val = get_sort_value(left[i], key_name)
        right_val = get_sort_value(right[j], key_name)

        if (descending and left_val >= right_val) or (not descending and left_val <= right_val):
            merged.append(left[i])
            i += 1
        else:
            merged.append(right[j])
            j += 1

    # Add any remaining items from either half
    merged.extend(left[i:])
    merged.extend(right[j:])
    return merged


# Custom Merge Sort - O(n log n)
def merge_sort_events(events, key_name="risk_score", descending=True):
    # Base case: a list of 0 or 1 item is already sorted
    if len(events) <= 1:
        return list(events)

    mid = len(events) // 2
    left_half = merge_sort_events(events[:mid], key_name, descending)
    right_half = merge_sort_events(events[mid:], key_name, descending)

    return merge_lists(left_half, right_half, key_name, descending)


# Custom Binary Search by Event ID - O(log n)
# Assumes sorted_events is already sorted ascending by event_id
def binary_search_by_id(sorted_events, target_id):
    target = target_id.strip()
    if not target:
        return None, 0

    low = 0
    high = len(sorted_events) - 1
    comparisons = 0

    while low <= high:
        mid = (low + high) // 2
        current = sorted_events[mid]
        comparisons += 1

        if current.event_id == target:
            return current, comparisons
        elif current.event_id < target:
            low = mid + 1
        else:
            high = mid - 1

    return None, comparisons


# Checks if an event matches a known attack stage
def get_attack_stage(event):
    if isinstance(event, FirewallAlert):
        if event.action in ("BLOCK", "DROP", "DENY"):
            return "Firewall Scan"
        if event.action == "ALLOW" and event.port in FirewallAlert.HIGH_RISK_PORTS:
            return "Firewall Scan"

    elif isinstance(event, LoginAttempt):
        if event.outcome == "FAILURE" and event.failed_streak >= 3:
            return "Brute Force Login"
        if event.outcome == "SUCCESS" and event.failed_streak >= 2:
            return "Compromised Login"

    elif isinstance(event, FileAccessEvent):
        if not event.authorized:
            if event.sensitivity_level in ("HIGH", "CRITICAL"):
                return "Unauthorized Sensitive File Access"
            return "Unauthorized File Access"

    return None


# Recursive function to trace an IP's chronological events into an attack chain
def trace_attack_chain(events, index=0):
    # Base case: reached the end of the event list
    if index >= len(events):
        return []

    current_event = events[index]
    stage = get_attack_stage(current_event)

    # Recursive call: trace the rest of the timeline
    rest_of_chain = trace_attack_chain(events, index + 1)

    if stage is None:
        return rest_of_chain

    # Skip consecutive duplicates of the same stage (keeps the latest/peak event)
    if len(rest_of_chain) > 0 and rest_of_chain[0][0] == stage:
        return rest_of_chain

    return [(stage, current_event)] + rest_of_chain


# Formats the attack chain list as a readable string
def format_attack_chain(chain):
    if not chain:
        return "No multi-stage attack pattern detected."
    stages = [stage for stage, event in chain]
    return " -> ".join(stages)