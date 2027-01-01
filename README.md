# oddlogin

Reads an SSH log and points out logins that look wrong. Every alert says why. Here it is on a simulated log:

```
$ python -m oddlogin sample auth.log
$ python -m oddlogin scan auth.log --year 2026
Dec 04 12:13:14   53%  admin from 203.0.113.149: 15 failed logins from this IP in 60 s
Dec 05 08:18:19   80%  kabir from 203.0.113.97: kabir never came from this IP before; kabir rarely logs in around 08:00
Dec 11 01:52:16   52%  root from 203.0.113.65: 17 failed logins from this IP in 60 min
Dec 12 23:39:34   53%  root from 203.0.113.25: 14 failed logins from this IP in 60 s
4 alerts
```

A new IP or an odd hour alone is not enough for an alert. It learns what is normal, then combines the signals with Bayes' rule. Failed logins are counted over a minute and over an hour, so slow password guessing shows up too.

So far it has only been tested on simulated logs: 97% of its alerts were real, and it caught 80% of the attacks. Run `python -m oddlogin evaluate` to see for yourself.

It still misses a stolen password used at the person's usual hours, because that looks just like travel. Guessing at one try every 5 minutes or slower gets past it too.

Needs Python 3.11 or newer, nothing to install. Tests: `python -m unittest`
