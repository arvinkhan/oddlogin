# oddlogin

Reads an SSH log and points out logins that look wrong. Every alert says why. Here it is on a simulated log:

```
$ python -m oddlogin sample auth.log
$ python -m oddlogin scan auth.log --year 2026
Dec 04 12:13:14   53%  admin from 203.0.113.149: 15 failed logins from this IP in 60 s
Dec 05 08:18:19   80%  kabir from 203.0.113.97: kabir never came from this IP before; kabir rarely logs in around 08:00
```

A new IP or an odd hour alone is not enough for an alert. It learns what is normal, then combines the signals with Bayes' rule.

Still in progress. So far it has only been tested on simulated logs: 96% of its alerts were real, and it caught 60% of the attacks. It misses slow password guessing completely. Run `python -m oddlogin evaluate` to see for yourself.

Needs Python 3.11 or newer, nothing to install. Tests: `python -m unittest`
