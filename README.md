# CyberLog Analyzer

A Python tool that reads login logs and tries to find brute-force attacks and other suspicious login activity. It only reads log files you give it. It does not scan networks or connect to anything, and it uses only the Python standard library.



Made by Sukrit Pandey, Mechatronics and Automation Engineering, IIIT Bhagalpur.

## How this was built

This is a learning project. I am using it to learn how attacks look in logs by reading the code, running the tests and changing the thresholds to see what happens.

## What it does

* Reads Linux auth logs (.log, .txt) and Windows event CSV files
* Finds many failed logins from one IP, one IP trying many usernames, and many failures on one account
* Finds a successful login that comes after many failed ones
* Finds login attempts at night (12 am to 5 am)
* Marks IPs as public or private
* Gives each IP a risk score from 0 to 100 and shows the reason for every point
* Saves reports as TXT, CSV and JSON
* Has a simple menu in the terminal

A few wrong passwords is normal, so one or two failures are never flagged. The default threshold is 5 failed attempts and you can change it when you analyze a file.

## Files

```
main.py              terminal menu
log\_reader.py        reads the log files
detector.py          detection rules and settings
analyzer.py          risk scores, timeline and summary
report\_generator.py  writes the reports
sample\_logs/         fake logs for testing
reports/             reports are saved here
tests/               unit tests
```

The sample logs are made-up data. The public IPs are from the reserved example ranges.

## How to run

You need Python 3.8 or newer. Nothing else to install.

```
python main.py
```

Choose 1 and press Enter to load the sample attack log, then Enter again for the default threshold. After that you can use options 2 to 7. Option 6 saves the reports.

To run the tests:

```
python -m unittest discover -s tests -v
```

## Example

Option 4 on `sample\_logs/suspicious\_activity.log`:

```
203.0.113.45 \[public]  score 100/100 (High)
    +30: 19 failed logins (threshold is 5)
    +25: Rapid failed logins
    +20: Many usernames targeted
    +10: Repeated attempts on one account
    +30: Successful login after failures
    +10: 20 login attempt(s) at unusual hours
    +5: source is a public address
    Score capped at 100
```

## How the score works

Points are added for each thing found (the weights are at the top of `analyzer.py`). 1-30 is Low, 31-60 is Medium and 61-100 is High. An IP is only called suspicious from 31 up. A high score means it is worth checking, not that the IP is definitely an attacker. Internal (private) IPs lose 10 points because mistyped passwords by real users are common.

## Limitations

* It will not catch every attack and it can give false alarms. It is not a replacement for a real security system.
* Linux logs have no year, so it uses the current year.
* Only IPv4 addresses, SSH-style Failed/Accepted lines, and Windows events 4624 and 4625 are understood.
* Slow attacks over many days, or attacks from many IPs, can be missed.
* Log files must be UTF-8. UTF-16 files do not work.
* The thresholds were chosen for the sample logs and would need tuning for real logs.

## Things I want to add

* IPv6 and more log types
* My own detection rules
* Settings file for thresholds
* HTML report

## License

MIT, see `LICENSE`.

