from detector import (
    BRUTE_FORCE_TYPES,
    build_ip_stats,
    count_failed_by_user,
    find_account_hammering,
    find_rapid_failures,
    find_success_after_failures,
    find_unusual_hours,
    find_username_spraying,
    format_time,
    merge_settings,
)

WEIGHTS = {
    "many_failures": 30,
    "rapid_failures": 25,
    "username_spraying": 20,
    "account_hammering": 10,
    "success_after_failures": 30,
    "unusual_hours": 10,
    "public_source": 5,
    "private_source": -10,
}

LABELS = {
    "rapid_failures": "Rapid failed logins",
    "username_spraying": "Many usernames targeted",
    "account_hammering": "Repeated attempts on one account",
    "success_after_failures": "Successful login after failures",
}

SUSPICIOUS_SCORE = 31
HIGH_SCORE = 61


def risk_level(score):
    if score <= 0:
        return "None"
    if score <= 30:
        return "Low"
    if score <= 60:
        return "Medium"
    return "High"


def score_ip(stat, incident_types, unusual_count, settings):
    score = 0
    reasons = []
    threshold = settings["threshold"]
    flagged = stat["failed"] >= threshold

    if flagged:
        points = WEIGHTS["many_failures"]
        score += points
        reasons.append(
            "+" + str(points) + ": " + str(stat["failed"]) + " failed logins (threshold is "
            + str(threshold) + ")"
        )

    for kind in ["rapid_failures", "username_spraying", "account_hammering", "success_after_failures"]:
        if kind in incident_types:
            points = WEIGHTS[kind]
            score += points
            reasons.append("+" + str(points) + ": " + LABELS[kind])

    if unusual_count > 0:
        points = WEIGHTS["unusual_hours"]
        score += points
        reasons.append(
            "+" + str(points) + ": " + str(unusual_count) + " login attempt(s) at unusual hours"
        )

    if flagged and stat["kind"] == "public":
        points = WEIGHTS["public_source"]
        score += points
        reasons.append("+" + str(points) + ": source is a public address")

    if stat["kind"] == "private" and (flagged or len(incident_types) > 0):
        points = WEIGHTS["private_source"]
        score += points
        reasons.append(str(points) + ": source is a private (internal) address")

    if score > 100:
        reasons.append("Score capped at 100")
    score = max(0, min(100, score))
    return score, reasons


def incident_time(incident):
    if incident["type"] == "success_after_failures":
        return incident["end"]
    return incident["start"]


def build_timeline(entries, incidents, suspicious_ips):
    buckets = {}

    for entry in entries:
        if entry["status"] == "failed" and entry["ip"] in suspicious_ips:
            hour = format_time(entry["time"])[:13] + ":00"
            if hour not in buckets:
                buckets[hour] = {"failed": 0, "ips": [], "events": []}
            buckets[hour]["failed"] += 1
            if entry["ip"] not in buckets[hour]["ips"]:
                buckets[hour]["ips"].append(entry["ip"])

    for incident in incidents:
        if incident["ip"] in suspicious_ips or incident["type"] == "success_after_failures":
            hour = incident_time(incident)[:13] + ":00"
            if hour not in buckets:
                buckets[hour] = {"failed": 0, "ips": [], "events": []}
            buckets[hour]["events"].append(LABELS[incident["type"]] + ": " + incident["reason"])
            if incident["ip"] not in buckets[hour]["ips"]:
                buckets[hour]["ips"].append(incident["ip"])

    timeline = []
    for hour in sorted(buckets):
        timeline.append({
            "hour": hour,
            "failed": buckets[hour]["failed"],
            "ips": buckets[hour]["ips"],
            "events": buckets[hour]["events"],
        })
    return timeline


def build_overall(ip_risks):
    if len(ip_risks) == 0:
        return {
            "score": 0,
            "level": "None",
            "reasons": ["No source IP collected any risk points."],
        }
    top = ip_risks[0]
    others = 0
    for row in ip_risks[1:]:
        if row["risk_score"] >= SUSPICIOUS_SCORE:
            others += 1
    score = min(100, top["risk_score"] + 5 * others)
    reasons = ["Highest single-IP score: " + top["ip"] + " with " + str(top["risk_score"]) + "/100"]
    if others > 0:
        reasons.append(str(others) + " other IP(s) at Medium risk or above (+5 each)")
    return {"score": score, "level": risk_level(score), "reasons": reasons}


def build_summary(results):
    stats = results["statistics"]
    parts = []

    parts.append(
        "The log contains " + str(stats["total_entries"]) + " entries between "
        + stats["first_event"] + " and " + stats["last_event"] + ". "
        + str(stats["successful_logins"]) + " logins succeeded and " + str(stats["failed_logins"])
        + " failed. Activity came from " + str(stats["unique_ips"]) + " unique IP addresses ("
        + str(stats["public_ips"]) + " public, " + str(stats["private_ips"]) + " private)."
    )

    suspicious = results["suspicious_ips"]
    if len(results["ip_risks"]) == 0:
        parts.append("No IP address collected any risk points. This looks like routine activity.")
    elif len(suspicious) == 0:
        parts.append(
            "Some IP addresses collected a few risk points, but none reached Medium risk ("
            + str(SUSPICIOUS_SCORE) + "+), so nothing here is treated as suspicious."
        )
    else:
        top = suspicious[0]
        parts.append(
            str(len(suspicious)) + " IP address(es) reached Medium risk or higher. The highest is "
            + top["ip"] + " (" + top["kind"] + ") with " + str(top["risk_score"]) + "/100 ("
            + top["risk_level"] + "), with " + str(top["failed"]) + " failed and "
            + str(top["success"]) + " successful logins."
        )
        for incident in results["incidents"]:
            if incident["ip"] == top["ip"]:
                parts.append("- " + incident["reason"] + ".")

    if len(results["brute_force"]) > 0:
        parts.append(
            str(len(results["brute_force"])) + " potential brute-force incident(s) matched the detection rules."
        )

    if len(results["login_patterns"]) > 0:
        parts.append(
            str(len(results["login_patterns"])) + " successful login(s) followed a streak of failures. "
            "This can mean a password was guessed, or that a real user finally typed it correctly, "
            "so each one should be reviewed by hand."
        )

    if len(results["flagged_accounts"]) > 0:
        names = []
        for row in results["flagged_accounts"]:
            names.append(row["user"] + " (" + str(row["failed"]) + ")")
        parts.append("Accounts with repeated failures: " + ", ".join(names) + ".")

    if len(results["unusual_hours"]) > 0:
        parts.append(
            str(len(results["unusual_hours"])) + " login attempt(s) happened during unusual hours."
        )

    overall = results["overall"]
    parts.append("Overall risk for this log: " + overall["level"] + " (" + str(overall["score"]) + "/100).")

    if overall["level"] in ("Medium", "High"):
        parts.append(
            "Suggested next steps: check the flagged IPs against your expected users, review the "
            "successful logins listed under high-risk activities, and consider rate limiting or "
            "blocking repeat offenders at the firewall."
        )
    return parts


def analyze(read_result, custom_settings=None):
    settings = merge_settings(custom_settings)
    entries = read_result["entries"]
    ip_stats = build_ip_stats(entries)

    rapid = find_rapid_failures(entries, settings)
    spraying = find_username_spraying(entries, settings)
    hammering = find_account_hammering(entries, settings)
    patterns = find_success_after_failures(entries, settings)
    unusual = find_unusual_hours(entries, settings)

    incidents = rapid + spraying + hammering + patterns
    incidents = sorted(incidents, key=lambda incident: incident["start"])
    brute_force = [item for item in incidents if item["type"] in BRUTE_FORCE_TYPES]

    types_by_ip = {}
    for incident in incidents:
        if incident["ip"] not in types_by_ip:
            types_by_ip[incident["ip"]] = []
        types_by_ip[incident["ip"]].append(incident["type"])

    unusual_by_ip = {}
    for item in unusual:
        if item["ip"] != "":
            unusual_by_ip[item["ip"]] = unusual_by_ip.get(item["ip"], 0) + 1

    ip_ranking = []
    for ip in ip_stats:
        stat = ip_stats[ip]
        score, reasons = score_ip(stat, types_by_ip.get(ip, []), unusual_by_ip.get(ip, 0), settings)
        ip_ranking.append({
            "ip": ip,
            "kind": stat["kind"],
            "total": stat["total"],
            "failed": stat["failed"],
            "success": stat["success"],
            "users_targeted": len(stat["failed_users"]),
            "first_seen": format_time(stat["first"]),
            "last_seen": format_time(stat["last"]),
            "risk_score": score,
            "risk_level": risk_level(score),
            "reasons": reasons,
        })
    ip_ranking = sorted(ip_ranking, key=lambda row: row["total"], reverse=True)
    ip_risks = sorted([row for row in ip_ranking if row["risk_score"] > 0],
                      key=lambda row: row["risk_score"], reverse=True)
    suspicious = [row for row in ip_risks if row["risk_score"] >= SUSPICIOUS_SCORE]
    suspicious_ips = [row["ip"] for row in suspicious]

    score_by_ip = {}
    for row in ip_risks:
        score_by_ip[row["ip"]] = row["risk_score"]

    high_risk = []
    for incident in incidents:
        score = score_by_ip.get(incident["ip"], 0)
        if incident["type"] == "success_after_failures" or score >= HIGH_SCORE:
            high_risk.append({
                "time": incident_time(incident),
                "ip": incident["ip"],
                "activity": LABELS[incident["type"]],
                "detail": incident["reason"],
                "ip_risk_score": score,
            })
    high_risk = sorted(high_risk, key=lambda item: item["time"])

    failed_by_user = count_failed_by_user(entries)
    failed_users = [{"user": name, "failed": failed_by_user[name]} for name in failed_by_user]
    failed_users = sorted(failed_users, key=lambda row: row["failed"], reverse=True)
    flagged_accounts = [row for row in failed_users if row["failed"] >= settings["threshold"]]

    failed_ips = [
        {"ip": row["ip"], "kind": row["kind"], "failed": row["failed"],
         "flagged": row["failed"] >= settings["threshold"]}
        for row in ip_ranking if row["failed"] > 0
    ]
    failed_ips = sorted(failed_ips, key=lambda row: row["failed"], reverse=True)

    all_users = []
    for entry in entries:
        if entry["user"] != "" and entry["user"] not in all_users:
            all_users.append(entry["user"])

    times = [entry["time"] for entry in entries]
    statistics = {
        "log_format": read_result["format"],
        "total_entries": len(entries),
        "successful_logins": len([e for e in entries if e["status"] == "success"]),
        "failed_logins": len([e for e in entries if e["status"] == "failed"]),
        "other_events": len([e for e in entries if e["status"] == "other"]),
        "skipped_lines": read_result["skipped"],
        "unique_ips": len(ip_stats),
        "public_ips": len([ip for ip in ip_stats if ip_stats[ip]["kind"] == "public"]),
        "private_ips": len([ip for ip in ip_stats if ip_stats[ip]["kind"] == "private"]),
        "unique_users": len(all_users),
        "first_event": format_time(min(times)) if times else "",
        "last_event": format_time(max(times)) if times else "",
        "suspicious_ips": len(suspicious),
        "brute_force_incidents": len(brute_force),
        "high_risk_activities": len(high_risk),
    }

    results = {
        "source": read_result["path"],
        "settings": settings,
        "statistics": statistics,
        "failed_by_ip": failed_ips,
        "failed_by_user": failed_users,
        "flagged_accounts": flagged_accounts,
        "incidents": incidents,
        "brute_force": brute_force,
        "login_patterns": patterns,
        "unusual_hours": unusual,
        "ip_ranking": ip_ranking,
        "ip_risks": ip_risks,
        "suspicious_ips": suspicious,
        "high_risk": high_risk,
        "timeline": build_timeline(entries, incidents, suspicious_ips),
        "overall": build_overall(ip_risks),
    }
    results["summary"] = build_summary(results)
    return results
