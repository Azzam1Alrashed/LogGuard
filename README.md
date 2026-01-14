**LogGuard** is a lightweight SOC toolkit designed to automate the detection of Brute Force attacks by analyzing system and web logs.

## Core Features
- **Log Analysis:** Supports Apache (Web) and Windows (System) log formats.
- **Threat Detection:** Identifies Brute Force attempts based on failed login thresholds.
- **Incident Reporting:** Automatically generates timestamped reports with detected IOCs (IPs).
- **Arabic Support:** Full support for logs containing Arabic characters (UTF-8).

## Project Structure
- `scan.py`: The main detection engine.
- `logs/`: Directory containing sample logs for testing.
- `README.md`: Project documentation.

## How to Run
```bash
python scan.py <log_file> <log_type>