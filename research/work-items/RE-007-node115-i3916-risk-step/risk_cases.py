"""Cases for the risk step 0x2bf2ed0. Their first part has the format of the auto-deleveraging cases.

The trade prices of those cases are the marks before the step here, and their marks come with the refresh."""
import random

import risk
import joined
from adl_cases import state

SECOND = 10 ** 9


def step(c, **changes):
    c = dict(c, contexts=True, decimals=[2] * len(c["metas"]), next_trade=7000, liquidations=5, since=9 * SECOND, quiet=0, scan_all=0)
    c.setdefault("distributor", joined.distributor())
    c.update(changes)
    return c


def named():
    out = {name: step(c) for name, c in joined.named().items()}
    for name, c in joined.adl_cases.named().items():
        # Their accounts to check do not matter here: the step finds its own.
        out.setdefault(name, step(c))
    triggered, dex3 = out["triggered"], out["dex 3, isolated"]
    out["quiet"] = step(triggered, quiet=1)
    out["no events"] = step(triggered, contexts=False)
    out["trade number at the maximum"] = step(triggered, next_trade=risk.MAX)
    out["count at the maximum"] = step(triggered, liquidations=risk.MAX)
    inactive = [u for u in triggered["active"] if u != triggered["user"]]
    out["not in the active set"] = step(triggered, active=inactive)
    out["not in the active set, all are scanned"] = step(triggered, active=inactive, scan_all=1)
    for since in (0, 2_499_999_999, 2_500_000_000, 2_500_000_001):
        out["dex 3, %d ns after the last" % since] = step(dex3, since=since)
        out["main DEX, %d ns after the last" % since] = step(triggered, since=since)
    out["dex 3, quiet"] = step(dex3, quiet=1)
    return out


def drawn(seed):
    c, r = joined.drawn(seed), random.Random(3 * 10 ** 6 + seed)
    return step(c, next_trade=r.randint(0, 10 ** 9), liquidations=r.randint(0, 9), quiet=r.randint(0, 1), scan_all=int(r.random() < 0.2),
                contexts=r.random() < 0.8)


def every(count):
    cases = named()
    cases.update({"drawn %d" % seed: drawn(seed) for seed in range(count)})
    return cases


def case_line(c):
    return " ".join(map(str, [joined.case_line(c), c["next_trade"], c["liquidations"], c["scan_all"], c["since"]]))


def result_line(c, r):
    if "panic" in r:
        return "panic " + r["panic"]
    if r["early"]:
        return "early"
    log = r["log"]
    # The order of everything that is recorded.
    shown = ["prices"] + ["status"] * (c["dex"] == 0 and not c["quiet"]) + ["refresh", "scan"]
    fills = [row[1:] for row in log if row[0] == "fill"]
    shown += ["fill"] * len(fills) + ["drain %d" % len(fills)]
    cancels = [row[1:] for row in log if row[0] == "cancel"]
    for asset in sorted({asset for asset, _ in cancels}):
        users = [user for a, user in cancels if a == asset]
        shown += ["cancel"] * len(users) + ["drain %d" % len(users)]
    assert shown == [row[0] if row[0] != "drain" else "drain %d" % row[1] for row in log], "order of the calls"
    assert r["traded"] == c["prices"], "traded at the marks before the refresh"
    assert r["set_time"] == (not c["quiet"]), "time of the update"
    scanned = next(row[1] for row in log if row[0] == "scan")
    words = ["scanned", len(scanned)] + [u[0] for u in scanned] + ["fills", len(fills)] + [w for row in fills for w in row]
    words += ["cancelled", len(cancels)] + [w for asset, user in cancels for w in (asset, user[0])]
    words += ["collected", len(r["collected"])] + r["collected"] + ["payments", len(r["payments"])]
    words += [w for user, amount in r["payments"] for w in (user[0], amount)]
    words += ["fee-value", r["fee_value"], "liquidations", r["liquidations"], "next-trade", r["next_trade"]]
    return " ".join(map(str, words)) + " " + state.result_line(dict(events=[], alerts=r["alerts"], after=r["after"]))
