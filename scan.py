import re
import os
import sys
from collections import Counter
from datetime import datetime

# الأنماط والقواعد
LOG_CONFIG = {
    'apache': {
        'pattern': r'(?P<ip>\d+\.\d+\.\d+\.\d+).*"(POST|GET).*" 401',
        'threshold': 5
    },
    'windows': {
        'pattern': r'EventID: 4625.*User: (?P<user>\w+).*Source: (?P<ip>\d+\.\d+\.\d+\.\d+)',
        'threshold': 10
    }
}

def analyze_logs(file_path, log_type):
    if log_type not in LOG_CONFIG:
        raise ValueError(f"Unsupported log type: {log_type}")

    config = LOG_CONFIG[log_type]
    failed_attempts = []

    try:
        # هنا تم إضافة encoding='utf-8' لحل مشكلتك
        with open(file_path, 'r', encoding='utf-8') as file:
            for line in file:
                match = re.search(config['pattern'], line)
                if match:
                    failed_attempts.append(match.group('ip'))

        stats = Counter(failed_attempts)
        threats = {ip: count for ip, count in stats.items() if count >= config['threshold']}
        return threats

    except Exception as e:
        print(f"Error: {e}")
        return {}

def generate_report(threats, log_type):
    report_filename = f"incident_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
    with open(report_filename, "w", encoding='utf-8') as report:
        report.write("=== SOC Incident Report ===\n")
        if not threats:
            report.write("No threats detected.\n")
        else:
            for ip, count in threats.items():
                report.write(f"Detected Brute Force from IP: {ip} (Attempts: {count})\n")
    print(f"Report generated: {report_filename}")

def main():
    if len(sys.argv) < 3:
        print("Usage: python analyzer.py <log_file> <log_type>")
        sys.exit(1)

    log_file = sys.argv[1]
    log_type = sys.argv[2].lower()
    threats = analyze_logs(log_file, log_type)
    generate_report(threats, log_type)

if __name__ == "__main__":
    main()