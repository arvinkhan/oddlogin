"""Make fake logs with planted attacks, so the detector can be measured.

Normal people are messy on purpose: they mistype, forget passwords, work late
and log in from other places. The first 10 days have no attacks.
IPs come from ranges reserved for documentation, so they belong to nobody.
"""
import random
from datetime import datetime, timedelta

from .parser import LoginEvent

START = datetime(2026, 11, 24)
USERS = ("asha", "rohit", "dev", "meera", "kabir", "zoya")


def simulate(seed, days=30, clean_days=10):
    """Return [(event, attack name or None), ...] in time order."""
    rng = random.Random(seed)
    log = []

    def add(time, user, ip, ok, attack=None):
        log.append((LoginEvent(time, user, ip, ok), attack))

    for number, user in enumerate(USERS):
        home, first_hour = f"10.0.0.{11 + number}", rng.randint(8, 11)
        for day in range(days):
            travelling = rng.random() < 0.03
            ip = f"198.51.100.{rng.randint(1, 254)}" if travelling else home
            for _ in range(rng.randint(1, 4)):
                late_night = rng.random() < 0.02
                hour = rng.randint(0, 23) if late_night else first_hour + rng.randint(0, 8)
                time = START + timedelta(days=day, hours=hour, seconds=rng.randint(0, 3599))
                wrong = 0
                if rng.random() < 0.12:
                    wrong = rng.randint(1, 3)
                if rng.random() < 0.01:
                    wrong = rng.randint(5, 10)  # forgot the password
                for _ in range(wrong):
                    add(time, user, ip, False)
                    time += timedelta(seconds=rng.randint(3, 12))
                add(time, user, ip, True)

    def attack_start():
        return START + timedelta(days=rng.randint(clean_days, days - 1), seconds=rng.randint(0, 86399))

    def attacker_ip():
        return f"203.0.113.{rng.randint(1, 254)}"

    for n in (1, 2):
        time, ip = attack_start(), attacker_ip()
        for _ in range(rng.randint(30, 150)):
            add(time, rng.choice(("root", "admin", "test", "ubuntu")), ip, False, f"password hammering {n}")
            time += timedelta(seconds=rng.randint(1, 2))
    for n in (1, 2):
        add(attack_start(), rng.choice(USERS), attacker_ip(), True, f"stolen password {n}")
    time, ip = attack_start(), attacker_ip()
    for _ in range(40):
        add(time, "root", ip, False, "slow guessing 1")
        time += timedelta(seconds=rng.randint(90, 240))

    log.sort(key=lambda row: row[0].time)
    return log


def write_log(path, log):
    with open(path, "w", encoding="utf-8") as out:
        for n, (e, _) in enumerate(log):
            known = "" if e.user in USERS else "invalid user "
            out.write(f"{e.time:%b} {e.time.day:>2} {e.time:%H:%M:%S} server sshd[{1000 + n}]: "
                      f"{'Accepted' if e.ok else 'Failed'} password for {known}{e.user} "
                      f"from {e.ip} port {40000 + n % 20000} ssh2\n")
