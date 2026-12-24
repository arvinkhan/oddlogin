"""python -m oddlogin scan /var/log/auth.log"""
import argparse
from datetime import date

from . import evaluate, simulate
from .detector import Detector, find_alerts
from .parser import read_events


def scan(opts):
    found = 0
    with open(opts.log, encoding="utf-8", errors="replace") as lines:
        for alert in find_alerts(read_events(lines, opts.year), Detector(opts.threshold)):
            e = alert.event
            found += 1
            print(f"{e.time:%b %d %H:%M:%S}  {alert.score:>4.0%}  {e.user} from {e.ip}: {'; '.join(alert.reasons)}")
    print(f"{found} alert{'' if found == 1 else 's'}")


def main():
    parser = argparse.ArgumentParser(prog="oddlogin", description="Point out SSH logins that look wrong.")
    commands = parser.add_subparsers(required=True)

    one = commands.add_parser("scan", help="read a log and print alerts")
    one.add_argument("log")
    one.add_argument("--year", type=int, default=date.today().year, help="for old logs that carry no year")
    one.add_argument("--threshold", type=float, default=0.5, help="alert when the chance of an attack is this high")
    one.set_defaults(run=scan)

    two = commands.add_parser("evaluate", help="measure precision and recall on simulated logs")
    two.set_defaults(run=lambda opts: evaluate.main())

    three = commands.add_parser("sample", help="write a simulated log to try it on")
    three.add_argument("log")
    three.set_defaults(run=lambda opts: simulate.write_log(opts.log, simulate.simulate(seed=7)))

    opts = parser.parse_args()
    opts.run(opts)


if __name__ == "__main__":
    main()
