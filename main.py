import os

from analyzer import LABELS, analyze
from detector import DEFAULT_SETTINGS, describe_criteria
from log_reader import read_log_file
from report_generator import generate_reports

BASE_FOLDER = os.path.dirname(os.path.abspath(__file__))
DEFAULT_LOG = os.path.join(BASE_FOLDER, "sample_logs", "suspicious_activity.log")
DEFAULT_REPORTS = os.path.join(BASE_FOLDER, "reports")

current = {"results": None}


def print_heading(text):
    print("")
    print("=" * 64)
    print("  " + text)
    print("=" * 64)


def print_table(headers, rows, limit=15):
    if len(rows) == 0:
        print("  (nothing to show)")
        return
    shown = rows[:limit]
    widths = [len(header) for header in headers]
    for row in shown:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(str(cell)))
    print("  " + "  ".join(headers[i].ljust(widths[i]) for i in range(len(headers))))
    print("  " + "  ".join("-" * widths[i] for i in range(len(headers))))
    for row in shown:
        print("  " + "  ".join(str(row[i]).ljust(widths[i]) for i in range(len(headers))))
    if len(rows) > limit:
        print("  ... and " + str(len(rows) - limit) + " more")


def show_menu():
    print("")
    print("+" + "-" * 62 + "+")
    print("|" + "CyberLog Analyzer - Security Log Review".center(62) + "|")
    print("+" + "-" * 62 + "+")
    print("  1. Analyze a log file")
    print("  2. View failed login attempts")
    print("  3. Detect potential brute-force attacks")
    print("  4. View suspicious IP addresses")
    print("  5. View high-risk activities")
    print("  6. Generate security report")
    print("  7. View overall statistics")
    print("  8. Exit")
    results = current["results"]
    if results is None:
        print("  Loaded log: none")
    else:
        name = os.path.basename(results["source"])
        overall = results["overall"]
        print("  Loaded log: " + name + "  |  overall risk: " + overall["level"]
              + " (" + str(overall["score"]) + "/100)")


def have_results():
    if current["results"] is None:
        print("")
        print("  No log has been analyzed yet. Choose option 1 first.")
        return False
    return True


def ask_threshold():
    default = DEFAULT_SETTINGS["threshold"]
    text = input("Failed-attempt threshold [" + str(default) + "]: ").strip()
    if text == "":
        return default
    if text.isdigit() and int(text) >= 1:
        return int(text)
    print("  Not a valid number, using " + str(default) + ".")
    return default


def option_analyze():
    print_heading("Analyze a log file")
    print("  Supported: Linux auth logs (.log/.txt) and Windows event CSV exports.")
    path = input("Log file path (Enter to use the sample suspicious_activity.log): ")
    path = path.strip().strip('"').strip("'")
    if path == "":
        path = DEFAULT_LOG

    read_result = read_log_file(path)
    if read_result["error"] != "":
        print("")
        print("  Error: " + read_result["error"])
        return

    threshold = ask_threshold()
    current["results"] = analyze(read_result, {"threshold": threshold})
    results = current["results"]
    stats = results["statistics"]
    print("")
    print("  Loaded " + str(stats["total_entries"]) + " entries (" + stats["log_format"] + ").")
    if stats["skipped_lines"] > 0:
        print("  Skipped " + str(stats["skipped_lines"]) + " invalid line(s).")
    print("  Overall risk: " + results["overall"]["level"] + " (" + str(results["overall"]["score"]) + "/100)")
    for reason in results["overall"]["reasons"]:
        print("    - " + reason)
    print("  Use options 2-7 to explore the results.")


def option_failed_logins():
    if not have_results():
        return
    results = current["results"]
    stats = results["statistics"]
    threshold = results["settings"]["threshold"]
    print_heading("Failed login attempts")
    print("  Total failed logins: " + str(stats["failed_logins"]) + "  (threshold: " + str(threshold) + ")")

    print("")
    print("  Failures by IP address")
    rows = []
    for row in results["failed_by_ip"]:
        flag = "ABOVE THRESHOLD" if row["flagged"] else ""
        rows.append([row["ip"], row["kind"], row["failed"], flag])
    print_table(["IP", "Type", "Failed", "Note"], rows)

    print("")
    print("  Failures by account")
    rows = []
    for row in results["failed_by_user"]:
        flag = "REPEATED FAILURES" if row["failed"] >= threshold else ""
        rows.append([row["user"], row["failed"], flag])
    print_table(["Account", "Failed", "Note"], rows)


def option_brute_force():
    if not have_results():
        return
    results = current["results"]
    print_heading("Potential brute-force activity")
    print("  Detection criteria:")
    for text in describe_criteria(results["settings"]):
        print("   - " + text)

    print("")
    print("  Incidents found: " + str(len(results["brute_force"])))
    for incident in results["brute_force"]:
        print("")
        print("  [" + LABELS[incident["type"]] + "]  " + incident["start"] + " to " + incident["end"])
        print("    " + incident["reason"])

    print("")
    print("  Login pattern analysis (failures followed by a successful login)")
    if len(results["login_patterns"]) == 0:
        print("    None found.")
    for incident in results["login_patterns"]:
        print("    " + incident["end"] + "  " + incident["reason"])


def option_suspicious_ips():
    if not have_results():
        return
    results = current["results"]
    print_heading("Suspicious IP addresses")
    print("  An IP is listed here when its risk score is 31 or higher.")
    print("  A high score means 'worth investigating', not 'proven malicious'.")
    print("")
    if len(results["suspicious_ips"]) == 0:
        print("  No suspicious IP addresses found.")
    for row in results["suspicious_ips"]:
        print("  " + row["ip"] + " [" + row["kind"] + "]  score " + str(row["risk_score"])
              + "/100 (" + row["risk_level"] + ")")
        for reason in row["reasons"]:
            print("      " + reason)

    print("")
    print("  IP activity ranking (most active first)")
    rows = []
    for row in results["ip_ranking"]:
        rows.append([row["ip"], row["kind"], row["total"], row["failed"], row["success"],
                     row["users_targeted"], row["risk_score"], row["risk_level"]])
    print_table(["IP", "Type", "Events", "Failed", "OK", "Users", "Score", "Level"], rows, 10)


def option_high_risk():
    if not have_results():
        return
    results = current["results"]
    print_heading("High-risk activities")
    if len(results["high_risk"]) == 0:
        print("  No high-risk activities found.")
    for item in results["high_risk"]:
        print("  " + item["time"] + "  " + item["activity"] + "  (IP score " + str(item["ip_risk_score"]) + ")")
        print("      " + item["detail"])

    print("")
    print("  Attack timeline (suspicious activity grouped by hour)")
    if len(results["timeline"]) == 0:
        print("    Nothing to show.")
    for row in results["timeline"]:
        print("    " + row["hour"] + "  " + str(row["failed"]) + " failed attempt(s) from "
              + ", ".join(row["ips"]))
        for event in row["events"]:
            print("        * " + event)


def option_report():
    if not have_results():
        return
    folder = input("Report folder (Enter for 'reports' inside the project): ").strip().strip('"')
    if folder == "":
        folder = DEFAULT_REPORTS
    try:
        paths = generate_reports(current["results"], folder)
    except OSError as problem:
        print("")
        print("  Could not write the reports: " + str(problem))
        return
    print("")
    print("  Reports created:")
    for path in paths:
        print("    " + path)


def option_statistics():
    if not have_results():
        return
    results = current["results"]
    stats = results["statistics"]
    print_heading("Overall statistics")
    print("  Log file            : " + results["source"])
    print("  Log format          : " + stats["log_format"])
    print("  Total log entries   : " + str(stats["total_entries"]))
    print("  Successful logins   : " + str(stats["successful_logins"]))
    print("  Failed logins       : " + str(stats["failed_logins"]))
    print("  Other events        : " + str(stats["other_events"]))
    print("  Skipped lines       : " + str(stats["skipped_lines"]))
    print("  Unique IPs          : " + str(stats["unique_ips"]) + " ("
          + str(stats["public_ips"]) + " public, " + str(stats["private_ips"]) + " private)")
    print("  Unique usernames    : " + str(stats["unique_users"]))
    print("  Time range          : " + stats["first_event"] + " to " + stats["last_event"])
    print("  Suspicious IPs      : " + str(stats["suspicious_ips"]))
    print("  Brute-force events  : " + str(stats["brute_force_incidents"]))
    print("  High-risk activities: " + str(stats["high_risk_activities"]))
    print("  Overall risk        : " + results["overall"]["level"] + " ("
          + str(results["overall"]["score"]) + "/100)")

    print("")
    print("  Security summary")
    for part in results["summary"]:
        print("  " + part)


def main():
    actions = {
        "1": option_analyze,
        "2": option_failed_logins,
        "3": option_brute_force,
        "4": option_suspicious_ips,
        "5": option_high_risk,
        "6": option_report,
        "7": option_statistics,
    }
    try:
        while True:
            show_menu()
            choice = input("Choose an option (1-8): ").strip()
            if choice == "8":
                print("Goodbye.")
                break
            if choice in actions:
                actions[choice]()
            else:
                print("  Please enter a number from 1 to 8.")
    except (EOFError, KeyboardInterrupt):
        print("")
        print("Goodbye.")


if __name__ == "__main__":
    main()
