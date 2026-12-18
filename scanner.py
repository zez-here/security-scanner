import os
import re
import json
import argparse

PATTERNS = {
    "Hardcoded API Key": {
        "regex": r"(?i)(api_key|apikey|secret_key|token)\s*=\s*['\"][^'\"]{10,}['\"]",
        "severity": "HIGH",
    },
    "Hardcoded Password": {
        "regex": r"(?i)(password|passwd|pwd)\s*=\s*['\"][^'\"]+['\"]",
        "severity": "HIGH",
    },
    "Dangerous eval() Usage": {
        "regex": r"\beval\s*\(",
        "severity": "MEDIUM",
    },
}

TARGET_EXTENSIONS = {".py", ".env", ".yaml", ".yml", ".json", ".js"}
SKIP_DIRS = {".git", "__pycache__", "venv", ".venv", "node_modules"}

ANSI_COLORS = {
    "HIGH": "\033[91m",    # أحمر
    "MEDIUM": "\033[93m",  # أصفر
    "RESET": "\033[0m",
    "BOLD": "\033[1m",
}


def enable_windows_ansi():
    if os.name == "nt":
        os.system("")


def colorize(text, severity):
    color = ANSI_COLORS.get(severity, "")
    reset = ANSI_COLORS["RESET"]
    return f"{color}{text}{reset}" if color else text


def scan_file(file_path):
    findings = []
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for line_num, line in enumerate(f, start=1):
                for rule_name, rule in PATTERNS.items():
                    if re.search(rule["regex"], line):
                        findings.append({
                            "file": file_path,
                            "line": line_num,
                            "issue": rule_name,
                            "severity": rule["severity"],
                            "snippet": line.strip(),
                        })
    except Exception as e:
        print(f"[!] Failed to read {file_path}: {e}")
    return findings


def scan_directory(target_dir, skip_files=None):
    skip_files = {os.path.abspath(p) for p in (skip_files or set())}
    all_findings = []
    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for filename in files:
            _, ext = os.path.splitext(filename)
            if ext.lower() in TARGET_EXTENSIONS or filename == ".env":
                full_path = os.path.join(root, filename)
                if os.path.abspath(full_path) in skip_files:
                    continue
                all_findings.extend(scan_file(full_path))
    return all_findings


def print_summary(results):
    counts = {"HIGH": 0, "MEDIUM": 0}
    for item in results:
        sev = item.get("severity", "MEDIUM")
        counts[sev] = counts.get(sev, 0) + 1

    print("\n" + "=" * 45)
    print(f"{ANSI_COLORS['BOLD']}Scan Summary{ANSI_COLORS['RESET']}")
    print("=" * 45)
    print(f"Total issues : {len(results)}")
    print(f"  {colorize('HIGH', 'HIGH')}        : {counts.get('HIGH', 0)}")
    print(f"  {colorize('MEDIUM', 'MEDIUM')}      : {counts.get('MEDIUM', 0)}")
    print("-" * 45)

    for item in results:
        sev = item["severity"]
        badge = colorize(f"[{sev}]", sev)
        print(f"{badge} {item['file']}:{item['line']} -> {item['issue']}")
        print(f"       {item['snippet']}")


def main():
    enable_windows_ansi()
    parser = argparse.ArgumentParser(description="Simple Python Security & Secret Scanner")
    parser.add_argument("--path", default=".", help="Target directory path to scan (default: current directory)")
    parser.add_argument("--output", default="report.json", help="Output JSON report file (default: report.json)")
    args = parser.parse_args()

    results = scan_directory(args.path, skip_files={args.output})

    with open(args.output, "w", encoding="utf-8") as out:
        json.dump(results, out, indent=4, ensure_ascii=False)

    print_summary(results)
    print(f"\n[+] Report saved to: {args.output}")


if __name__ == "__main__":
    main()