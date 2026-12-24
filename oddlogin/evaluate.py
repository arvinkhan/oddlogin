"""How many alerts are real, and how many attacks are caught?"""
from collections import Counter

from .detector import Detector, find_alerts
from .simulate import simulate

TUNE_ON = range(0, 50)  # pick the threshold on these logs
TEST_ON = range(1000, 1050)  # then report on logs it has never seen


def measure(seeds, threshold):
    alerts = true_alerts = 0
    planted, caught = Counter(), Counter()
    for seed in seeds:
        log = simulate(seed)
        attack_of = dict(log)
        found = set()
        for alert in find_alerts((event for event, _ in log), Detector(threshold)):
            alerts += 1
            if attack_of[alert.event]:
                true_alerts += 1
                found.add(attack_of[alert.event])
        for name in {name for name in attack_of.values() if name}:
            kind = name.rsplit(" ", 1)[0]
            planted[kind] += 1
            caught[kind] += name in found
    precision = true_alerts / alerts if alerts else 0.0
    recall = sum(caught.values()) / sum(planted.values())
    return precision, recall, alerts, planted, caught


def f1(precision, recall):
    return 2 * precision * recall / (precision + recall) if precision + recall else 0.0


def main():
    print(f"Tuning on {len(TUNE_ON)} simulated months\n")
    print(f"{'threshold':>9}{'alerts':>8}{'precision':>11}{'recall':>8}{'F1':>7}")
    scores = {}
    for threshold in (0.02, 0.05, 0.1, 0.2, 0.3, 0.5, 0.7, 0.9, 0.99):
        precision, recall, alerts, _, _ = measure(TUNE_ON, threshold)
        scores[threshold] = f1(precision, recall)
        print(f"{threshold:>9}{alerts:>8}{precision:>11.0%}{recall:>8.0%}{scores[threshold]:>7.2f}")

    best = max(scores, key=scores.get)
    precision, recall, alerts, planted, caught = measure(TEST_ON, best)
    print(f"\nThreshold {best} on {len(TEST_ON)} new months: "
          f"{precision:.0%} of {alerts} alerts were real, {recall:.0%} of attacks were caught")
    for kind in planted:
        print(f"  {kind:<20}{caught[kind]:>4} of {planted[kind]} caught")


if __name__ == "__main__":
    main()
