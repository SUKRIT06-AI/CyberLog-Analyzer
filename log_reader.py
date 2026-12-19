import csv
import ipaddress
import os
from datetime import datetime

MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]

TIME_FORMATS = [
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%m/%d/%Y %H:%M:%S",
    "%m/%d/%Y %I:%M:%S %p",
]


def find_ip(text):
    words = text.replace(",", " ").split()
    for word in words:
        word = word.strip("()[];:")
        try:
            ipaddress.IPv4Address(word)
            return word
        except ValueError:
            pass
    return ""


def make_entry(line_number, when, user, ip, status, text):
    entry = {}
    entry["line"] = line_number
    entry["time"] = when
    entry["user"] = user
    entry["ip"] = ip
    entry["status"] = status
    entry["text"] = text
    return entry


def parse_linux_line(line, line_number, year):
    parts = line.split()
    if len(parts) < 6:
        return None

    month_name = parts[0].lower()
    if month_name not in MONTHS:
        return None
    if not parts[1].isdigit():
        return None

    clock = parts[2].split(":")
    if len(clock) != 3:
        return None
    for piece in clock:
        if not piece.isdigit():
            return None

    try:
        when = datetime(year, MONTHS.index(month_name) + 1, int(parts[1]),
                        int(clock[0]), int(clock[1]), int(clock[2]))
    except ValueError:
        return None

    message = " ".join(parts[5:])
    words = message.split()
    status = "other"
    user = ""

    if message.startswith("Failed ") and "for" in words:
        status = "failed"
        position = words.index("for")
        if words[position + 1] == "invalid":
            user = words[position + 3]
        else:
            user = words[position + 1]
    elif message.startswith("Accepted ") and "for" in words:
        status = "success"
        position = words.index("for")
        user = words[position + 1]

    ip = find_ip(message)
    return make_entry(line_number, when, user, ip, status, line.strip())


def parse_time_text(text):
    text = text.strip().replace("T", " ").rstrip("Z")
    text = text.split(".")[0]
    for time_format in TIME_FORMATS:
        try:
            return datetime.strptime(text, time_format)
        except ValueError:
            pass
    return None


def clean_header(name):
    return name.strip().lower().replace(" ", "").replace("_", "")


def first_value(row, keys):
    for key in keys:
        if key in row and row[key] != "":
            return row[key]
    return ""


def parse_windows_lines(lines):
    entries = []
    skipped = 0

    reader = csv.DictReader(lines)
    if reader.fieldnames is None:
        return entries, skipped
    reader.fieldnames = [clean_header(name) for name in reader.fieldnames]

    for row in reader:
        cleaned = {}
        for key in row:
            value = row[key]
            if key is None or value is None or isinstance(value, list):
                continue
            cleaned[key] = value.strip()

        when = parse_time_text(first_value(cleaned, ["timecreated", "time", "timestamp", "datetime", "date"]))
        event_id = first_value(cleaned, ["eventid", "id"])
        if when is None or event_id == "":
            skipped += 1
            continue

        if event_id == "4625":
            status = "failed"
        elif event_id == "4624":
            status = "success"
        else:
            status = "other"

        user = first_value(cleaned, ["account", "username", "user", "targetusername", "accountname"])
        ip = find_ip(first_value(cleaned, ["sourceip", "ipaddress", "sourcenetworkaddress", "ip", "sourceaddress"]))
        text = first_value(cleaned, ["message", "description"])
        if text == "":
            text = "Event " + event_id

        entries.append(make_entry(reader.line_num, when, user, ip, status, text))

    return entries, skipped


def read_log_file(path, year=None):
    result = {"path": path, "entries": [], "skipped": 0, "format": "", "error": ""}

    if not path:
        result["error"] = "No file path was given."
        return result
    if not os.path.exists(path):
        result["error"] = "File not found: " + path
        return result
    if os.path.isdir(path):
        result["error"] = "That path is a folder, not a log file: " + path
        return result

    extension = os.path.splitext(path)[1].lower()
    if extension not in (".log", ".txt", ".csv"):
        result["error"] = "Unsupported file type '" + extension + "'. Use a .log, .txt or .csv file."
        return result

    try:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as handle:
            lines = handle.read().splitlines()
    except OSError as problem:
        result["error"] = "Could not read the file: " + str(problem)
        return result

    real_lines = [line for line in lines if line.strip() != ""]
    if len(real_lines) == 0:
        result["error"] = "The file is empty."
        return result

    if year is None:
        year = datetime.now().year

    header = clean_header(real_lines[0])
    if "eventid" in header or "timecreated" in header:
        result["format"] = "Windows event CSV"
        entries, skipped = parse_windows_lines(real_lines)
    else:
        result["format"] = "Linux auth log"
        entries = []
        skipped = 0
        number = 0
        for line in lines:
            number += 1
            if line.strip() == "":
                continue
            entry = parse_linux_line(line, number, year)
            if entry is None:
                skipped += 1
            else:
                entries.append(entry)

    result["entries"] = entries
    result["skipped"] = skipped
    if len(entries) == 0:
        result["error"] = "No valid log entries were found in this file."
    return result
