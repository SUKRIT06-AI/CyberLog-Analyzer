import csv
import json
import os
from datetime import datetime

from analyzer import LABELS
from detector import describe_criteria


def make_file_base(results):
    name = os.path.splitext(os.path.basename(results["source"]))[0]
    cleaned = ""
    for character in name:
        if character.isalnum() or character in "-_":
            cleaned += character
        else:
            cleaned += "_"
    return "report_" + cleaned + "_" + datetime.now().strftime("%Y%m%d_%H%M%S")


def build_text_report(results):
    stats = results["statistics"]
    overall = results["overall"]
    lines = []

    lines.append("CYBERLOG ANALYZER - SECURITY REPORT")
    lines.append("=" * 60)
    lines.append("Generated : " + datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    lines.append("Log file  : " + results["source"])
    lines.append("Log format: " + stats["log_format"])
    lines.append("Threshold : " + str(results["settings"]["threshold"]) + " failed attempts")
    lines.append("")

    lines.append("OVERALL RISK: " + overall["level"] + " (" + str(overall["score"]) + "/100)")
    for reason in overall["reasons"]:
        lines.append("  - " + reason)
    lines.append("")

    lines.append("STATISTICS")
    lines.append("-" * 60)
    lines.append("Total log entries       : " + str(stats["total_entries"]))
    lines.append("Successful logins       : " + str(stats["successful_logins"]))
    lines.append("Failed logins           : " + str(stats["failed_logins"]))
    lines.append("Other events            : " + str(stats["other_events"]))
    lines.append("Skipped (invalid) lines : " + str(stats["skipped_lines"]))
    lines.append("Unique IP addresses     : " + str(stats["unique_ips"])
                 + " (" + str(stats["public_ips"]) + " public, " + str(stats["private_ips"]) + " private)")
    lines.append("Unique usernames        : " + str(stats["unique_users"]))
    lines.append("Time range              : " + stats["first_event"] + " to " + stats["last_event"])
    lines.append("Suspicious IPs          : " + str(stats["suspicious_ips"]))
    lines.append("Brute-force incidents   : " + str(stats["brute_force_incidents"]))
    lines.append("High-risk activities    : " + str(stats["high_risk_activities"]))
    lines.append("")

    lines.append("SUSPICIOUS IP ADDRESSES (risk 31 or higher)")
    lines.append("-" * 60)
    if len(results["suspicious_ips"]) == 0:
        lines.append("None.")
    for row in results["suspicious_ips"]:
        lines.append(row["ip"] + " [" + row["kind"] + "] score " + str(row["risk_score"])
                     + "/100 (" + row["risk_level"] + "), " + str(row["failed"]) + " failed, "
                     + str(row["success"]) + " successful")
        for reason in row["reasons"]:
            lines.append("    " + reason)
    lines.append("")

    lines.append("POTENTIAL BRUTE-FORCE INCIDENTS")
    lines.append("-" * 60)
    if len(results["brute_force"]) == 0:
        lines.append("None.")
    for incident in results["brute_force"]:
        lines.append(incident["start"] + "  " + LABELS[incident["type"]] + ": " + incident["reason"])
    lines.append("")

    lines.append("HIGH-RISK ACTIVITIES")
    lines.append("-" * 60)
    if len(results["high_risk"]) == 0:
        lines.append("None.")
    for item in results["high_risk"]:
        lines.append(item["time"] + "  " + item["activity"] + ": " + item["detail"])
    lines.append("")

    lines.append("DETECTION CRITERIA USED")
    lines.append("-" * 60)
    for text in describe_criteria(results["settings"]):
        lines.append("- " + text)
    lines.append("")

    lines.append("SECURITY SUMMARY")
    lines.append("-" * 60)
    for part in results["summary"]:
        lines.append(part)
    lines.append("")
    return "\n".join(lines)


def write_text_report(results, path):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(build_text_report(results))


def write_csv_report(results, path):
    stats = results["statistics"]
    with open(path, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["metric", "value"])
        writer.writerow(["log_file", results["source"]])
        writer.writerow(["overall_risk_score", results["overall"]["score"]])
        writer.writerow(["overall_risk_level", results["overall"]["level"]])
        writer.writerow(["total_entries", stats["total_entries"]])
        writer.writerow(["successful_logins", stats["successful_logins"]])
        writer.writerow(["failed_logins", stats["failed_logins"]])
        writer.writerow(["unique_ips", stats["unique_ips"]])
        writer.writerow(["suspicious_ips", stats["suspicious_ips"]])
        writer.writerow(["brute_force_incidents", stats["brute_force_incidents"]])
        writer.writerow(["high_risk_activities", stats["high_risk_activities"]])
        writer.writerow([])
        writer.writerow(["ip", "type", "total_events", "failed", "successful",
                         "users_targeted", "risk_score", "risk_level", "reasons"])
        for row in results["ip_ranking"]:
            writer.writerow([row["ip"], row["kind"], row["total"], row["failed"], row["success"],
                             row["users_targeted"], row["risk_score"], row["risk_level"],
                             " | ".join(row["reasons"])])


def write_json_report(results, path):
    data = dict(results)
    data["generated_at"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2)


def generate_reports(results, folder):
    os.makedirs(folder, exist_ok=True)
    base = os.path.join(folder, make_file_base(results))
    paths = [base + ".txt", base + ".csv", base + ".json"]
    write_text_report(results, paths[0])
    write_csv_report(results, paths[1])
    write_json_report(results, paths[2])
    return paths
