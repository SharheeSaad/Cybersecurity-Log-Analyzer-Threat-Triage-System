# Cybersecurity Log Analyzer & Threat Triage System (BIC3104d)

A modular Python CLI Security Operations Center (SOC) log analyzer and threat triage system built with Python standard library and `numpy`.

## Project Structure

- `models.py` — OOP domain models (`SecurityEvent` ABC, `LoginAttempt`, `FirewallAlert`, `FileAccessEvent`)
- `parser.py` — Manual recursive directory scanner (`scan_log_directory`) and strict pipe-delimited log validator (`parse_log_line`)
- `algorithms.py` — Hand-coded Merge Sort (`merge_sort_events`), Binary Search (`binary_search_by_id`), and recursive attack-chain tracer (`trace_attack_chain`)
- `analyzer.py` — `ThreatAnalyzer` engine (`set` blacklist, `dict` IP tracking, `tuple` raw snapshots, and `numpy` Z-score anomaly detection)
- `generate_sample_logs.py` — Generates nested sample logs under `sample_logs/`
- `main.py` — Interactive ANSI-colored SOC Terminal Dashboard

## Setup & Usage

1. Install the only external dependency:
   ```bash
   pip install -r requirements.txt
   ```

2. Generate (or reset) the nested sample log dataset:
   ```bash
   python generate_sample_logs.py
   ```

3. Launch the interactive CLI dashboard:
   ```bash
   python main.py
   ```
