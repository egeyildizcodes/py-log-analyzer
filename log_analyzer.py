#!/usr/bin/env python3

import argparse
import datetime as dt
import json
import os
import re
from collections import defaultdict


class LogAnalyzer:
    def __init__(self, logfile):
        self.logfile = logfile

    def _parse_line(self, line):
        parts = line.strip().split()
        if len(parts) < 5:
            return None

        month, day, time_str = parts[0], parts[1], parts[2]

        try:
            current_year = dt.datetime.now().year
            date_str = f"{current_year} {month} {day} {time_str}"
            timestamp = dt.datetime.strptime(date_str, "%Y %b %d %H:%M:%S")
        except ValueError:
            return None

        host = parts[3]
        message = " ".join(parts[4:])

        return {
            "timestamp": timestamp,
            "host": host,
            "message": message,
            "raw": line.strip()
        }

    def filter_entries(self, start=None, end=None, keyword=None):
        results = []

        keyword_re = re.compile(keyword, re.IGNORECASE) if keyword else None

        if not os.path.exists(self.logfile):
            raise FileNotFoundError(f"Log file not found: {self.logfile}")

        with open(self.logfile, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                parsed = self._parse_line(line)
                if not parsed:
                    continue

                entry_date = parsed["timestamp"].date()

                if start and entry_date < start:
                    continue
                if end and entry_date > end:
                    continue
                if keyword_re and not keyword_re.search(str(parsed["message"])):
                    continue

                results.append(parsed)

        return results

    @staticmethod
    def summarize(entries):
        by_user = defaultdict(int)
        by_ip = defaultdict(int)

        user_patterns = [
            re.compile(r"for (\w+)"),
            re.compile(r"user[=\s](\w+)", re.IGNORECASE),
        ]
        ip_pattern = re.compile(r"from ([\d\.]+)")

        for entry in entries:
            message = str(entry["message"])

            for pattern in user_patterns:
                match = pattern.search(message)
                if match:
                    by_user[match.group(1)] += 1
                    break

            ip_match = ip_pattern.search(message)
            if ip_match:
                by_ip[ip_match.group(1)] += 1

        return {
            "total": len(entries),
            "by_user": dict(by_user),
            "by_ip": dict(by_ip),
        }

    def generate_report(self, entries, to_json=False):
        summary = self.summarize(entries)

        if to_json:
            return json.dumps(
                {
                    "summary": summary,
                    "events": [
                        {
                            "timestamp": str(entry["timestamp"]),
                            "host": entry["host"],
                            "message": entry["message"],
                        }
                        for entry in entries
                    ],
                },
                indent=2
            )

        lines = []
        lines.append(f"Total events: {summary['total']}")
        lines.append("")
        lines.append("By user:")
        if summary["by_user"]:
            for user, count in summary["by_user"].items():
                lines.append(f"- {user}: {count}")
        else:
            lines.append("- No user data found")

        lines.append("")
        lines.append("By IP address:")
        if summary["by_ip"]:
            for ip, count in summary["by_ip"].items():
                lines.append(f"- {ip}: {count}")
        else:
            lines.append("- No IP data found")

        lines.append("")
        lines.append("Detailed matching events:")
        if entries:
            for entry in entries:
                lines.append(f"- {entry['timestamp']} | {entry['message']}")
        else:
            lines.append("- No matching events found")

        return "\n".join(lines)


def valid_date(date_str):
    try:
        return dt.datetime.strptime(date_str, "%Y-%m-%d").date()
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"Invalid date '{date_str}'. Use YYYY-MM-DD format."
        )


def parse_args():
    parser = argparse.ArgumentParser(description="Parse and summarize system log files")
    parser.add_argument("--file", required=True, help="Path to the log file")
    parser.add_argument("--start", type=valid_date, help="Start date (YYYY-MM-DD)")
    parser.add_argument("--end", type=valid_date, help="End date (YYYY-MM-DD)")
    parser.add_argument("--keyword", help="Keyword or regex to search for")
    parser.add_argument("--output", help="Optional output file path")
    parser.add_argument("--json", action="store_true", help="Output JSON report")
    return parser.parse_args()


def main():
    args = parse_args()

    if args.start and args.end and args.start > args.end:
        print("Error: start date cannot be later than end date.")
        return

    analyzer = LogAnalyzer(args.file)

    try:
        entries = analyzer.filter_entries(
            start=args.start,
            end=args.end,
            keyword=args.keyword
        )
    except FileNotFoundError as exc:
        print(exc)
        return
    except re.error as exc:
        print(f"Invalid regex pattern: {exc}")
        return

    report = analyzer.generate_report(entries, to_json=args.json)

    if args.output:
        folder = os.path.dirname(args.output)
        if folder:
            os.makedirs(folder, exist_ok=True)

        try:
            with open(args.output, "w", encoding="utf-8") as f:
                f.write(report)
            print(f"Report saved to {args.output}")
        except OSError as exc:
            print(f"Failed to write report: {exc}")
    else:
        print(report)


if __name__ == "__main__":
    main()