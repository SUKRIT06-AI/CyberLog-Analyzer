import ipaddress
from datetime import timedelta

DEFAULT_SETTINGS = {
    "threshold": 5,
    "window_minutes": 10,
    "spray_users": 3,
    "night_start": 0,
    "night_end": 5,
}

BRUTE_FORCE_TYPES = ["rapid_failures", "username_spraying", "account_hammering"]

DOCUMENTATION_NETWORKS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]


def merge_settings(custom):
    settings = dict(DEFAULT_SETTINGS)
    if custom:
        settings.update(custom)
    return settings


def format_time(value):
    if value is None:
        return ""
    return value.strftime("%Y-%m-%d %H:%M:%S")


def ip_kind(ip):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    for network in DOCUMENTATION_NETWORKS:
        if address in network:
            return "public"
    if address.is_private:
        return "private"
    return "public"


def build_ip_stats(entries):
    stats = {}
    for entry in entries:
        ip = entry["ip"]
        if ip == "":
            continue
        if ip not in stats:
            stats[ip] = {
                "total": 0,
                "failed": 0,
                "success": 0,
                "users": [],
                "failed_users": [],
                "first": entry["time"],
                "last": entry["time"],
                "kind": ip_kind(ip),
            }
        item = stats[ip]
        item["total"] += 1
        user = entry["user"]
        if entry["status"] == "failed":
            item["failed"] += 1
            if user != "" and user not in item["failed_users"]:
                item["failed_users"].append(user)
        elif entry["status"] == "success":
            item["success"] += 1
        if user != "" and user not in item["users"]:
            item["users"].append(user)
        if entry["time"] < item["first"]:
            item["first"] = entry["time"]
        if entry["time"] > item["last"]:
            item["last"] = entry["time"]
    return stats


def count_failed_by_user(entries):
    counts = {}
    for entry in entries:
        if entry["status"] == "failed" and entry["user"] != "":
            counts[entry["user"]] = counts.get(entry["user"], 0) + 1
    return counts


def make_incident(kind, ip, users, count, start, end, reason):
    return {
        "type": kind,
        "ip": ip,
        "users": users,
        "count": count,
        "start": format_time(start),
        "end": format_time(end),
        "reason": reason,
    }


def collect_failed_attempts(entries):
    attempts = {}
    for entry in entries:
        if entry["status"] == "failed" and entry["ip"] != "":
            if entry["ip"] not in attempts:
                attempts[entry["ip"]] = []
            attempts[entry["ip"]].append((entry["time"], entry["user"]))
    return attempts


def find_rapid_failures(entries, settings):
    attempts = collect_failed_attempts(entries)
    window = timedelta(minutes=settings["window_minutes"])
    incidents = []

    for ip in attempts:
        items = sorted(attempts[ip], key=lambda item: item[0])
        left = 0
        best = 0
        best_left = 0
        best_right = 0
        for right in range(len(items)):
            while items[right][0] - items[left][0] > window:
                left += 1
            count = right - left + 1
            if count > best:
                best = count
                best_left = left
                best_right = right

        if best >= settings["threshold"]:
            users = []
            for item in items[best_left:best_right + 1]:
                if item[1] != "" and item[1] not in users:
                    users.append(item[1])
            reason = (
                str(best) + " failed logins from " + ip + " within "
                + str(settings["window_minutes"]) + " minutes (threshold "
                + str(settings["threshold"]) + ")"
            )
            incidents.append(make_incident(
                "rapid_failures", ip, users, best,
                items[best_left][0], items[best_right][0], reason,
            ))
    return incidents


def find_username_spraying(entries, settings):
    attempts = collect_failed_attempts(entries)
    incidents = []

    for ip in attempts:
        items = sorted(attempts[ip], key=lambda item: item[0])
        users = []
        for item in items:
            if item[1] != "" and item[1] not in users:
                users.append(item[1])
        if len(users) >= settings["spray_users"] and len(items) >= settings["threshold"]:
            reason = (
                ip + " failed against " + str(len(users)) + " different usernames ("
                + ", ".join(users) + ") with " + str(len(items)) + " failed attempts in total"
            )
            incidents.append(make_incident(
                "username_spraying", ip, users, len(items),
                items[0][0], items[-1][0], reason,
            ))
    return incidents


def find_account_hammering(entries, settings):
    pairs = {}
    for entry in entries:
        if entry["status"] == "failed" and entry["ip"] != "" and entry["user"] != "":
            key = (entry["ip"], entry["user"])
            if key not in pairs:
                pairs[key] = []
            pairs[key].append(entry["time"])

    incidents = []
    for key in pairs:
        times = sorted(pairs[key])
        if len(times) >= settings["threshold"]:
            ip = key[0]
            user = key[1]
            reason = (
                str(len(times)) + " failed logins for account '" + user
                + "' from " + ip + " (threshold " + str(settings["threshold"]) + ")"
            )
            incidents.append(make_incident(
                "account_hammering", ip, [user], len(times),
                times[0], times[-1], reason,
            ))
    return incidents


def find_success_after_failures(entries, settings):
    ordered = sorted(entries, key=lambda entry: entry["time"])
    streaks = {}
    incidents = []

    for entry in ordered:
        ip = entry["ip"]
        if ip == "":
            continue
        if entry["status"] == "failed":
            if ip not in streaks:
                streaks[ip] = {"count": 0, "users": [], "first": entry["time"]}
            streak = streaks[ip]
            streak["count"] += 1
            if entry["user"] != "" and entry["user"] not in streak["users"]:
                streak["users"].append(entry["user"])
        elif entry["status"] == "success":
            streak = streaks.get(ip)
            if streak is not None and streak["count"] >= settings["threshold"]:
                reason = (
                    "Successful login for '" + entry["user"] + "' from " + ip
                    + " after " + str(streak["count"]) + " failed attempts (usernames tried: "
                    + ", ".join(streak["users"]) + ")"
                )
                users = list(streak["users"])
                if entry["user"] not in users:
                    users.append(entry["user"])
                incidents.append(make_incident(
                    "success_after_failures", ip, users, streak["count"],
                    streak["first"], entry["time"], reason,
                ))
            if ip in streaks:
                del streaks[ip]
    return incidents


def is_unusual_hour(hour, settings):
    start = settings["night_start"]
    end = settings["night_end"]
    if start <= end:
        return start <= hour < end
    return hour >= start or hour < end


def find_unusual_hours(entries, settings):
    found = []
    for entry in entries:
        if entry["status"] == "other":
            continue
        if is_unusual_hour(entry["time"].hour, settings):
            found.append({
                "time": format_time(entry["time"]),
                "ip": entry["ip"],
                "user": entry["user"],
                "status": entry["status"],
            })
    return found


def describe_criteria(settings):
    return [
        "Rapid failures: " + str(settings["threshold"]) + " or more failed logins from one IP within "
        + str(settings["window_minutes"]) + " minutes.",
        "Username spraying: one IP fails against " + str(settings["spray_users"])
        + " or more different usernames and has at least " + str(settings["threshold"]) + " failures in total.",
        "Account hammering: " + str(settings["threshold"]) + " or more failures against the same account from one IP.",
        "Success after failures: a successful login from an IP that just had "
        + str(settings["threshold"]) + " or more failures in a row.",
        "Unusual hours: login attempts between " + str(settings["night_start"]) + ":00 and "
        + str(settings["night_end"]) + ":00.",
        "A single failed login is never treated as an attack. People mistype passwords.",
    ]
