"""Cases for the market liquidations, and their one-line text form that the Rust test reads."""
import copy
import random

import backstop
import risk_cases
from adl_cases import state
from market import SECOND, bits

USER, A, B, C, D = state.USER, state.A, state.B, state.C, state.D
account, pos = state.account, state.pos
MOST = (1 << 64) - 1


def market(c, **changes):
    c = risk_cases.step(dict(c, prices=c["marks"], enabled=1, immediate=[], checked=[]))
    c.update(scanned=sorted(c["accounts"]), quote=0, reserves=[0], cooldown=30.0, testnet=0, skip=(0, 0), modes={}, checks={}, paid={}, refused=[],
             counts=[1, 2, 3, 4, 5], last={}, fills=[100])
    c.update(changes)
    return c


def one(cash, positions, **changes):
    """USER with these positions, on assets with prices 1000, 50 and 7."""
    more = {k: changes.pop(k) for k in ("marks", "accounts") if k in changes}
    accounts = {USER: account(cash, positions), **more.pop("accounts", {})}
    return market(state.finish(state.base(accounts=accounts, orders={}, liquidators=[], routes={}, fallback=A, touched=[], **more)), **changes)


def named_dex(c, dex=3):
    """On a named DEX. The account A becomes the DEX's own."""
    own = backstop.dex_address(dex)
    c = state.shifted(c, dex)
    name = lambda u: own if u == A else u  # noqa: E731
    out = dict(c)
    for key in ("accounts", "orders", "modes", "checks", "paid", "last"):
        out[key] = {name(u): v for u, v in c[key].items()}
    for key in ("scanned", "touched", "active", "refused", "immediate"):
        out[key] = sorted(map(name, c[key]))
    return out


def named():
    out = {}
    low = {0: pos(100), 1: pos(-50, table=51)}  # 97500 net, maintenance 2500 + 125
    out["one account"] = one(-97000, low)
    for cash in (-97500 + 2624, -97500 + 2625, -97500 + 2626):
        out["value %d" % (cash + 97500)] = one(cash, low)
    out["not scanned"] = one(-97000, low, scanned=[])
    out["scanned without a row"] = one(-97000, low, scanned=[B, USER])
    out["allowed liquidator"] = one(-97000, low, immediate=[USER])
    out["other allowed liquidators"] = one(-97000, low, immediate=[A, B])
    out["eleven allowed liquidators"] = one(-97000, low, immediate=[bytes([v]) * 20 for v in range(0x50, 0x5B)])
    out["position without size"] = one(-97000, {0: pos(100), 1: pos(0), 2: pos(0, 0, 1)})
    out["only debt"] = one(-5, {})
    iso = {0: pos(100, -99900, 1), 2: pos(-1000, 7010, 1)}
    out["two isolated"] = one(0, iso)
    out["isolated and cross"] = one(-2500, {**iso, 1: pos(50, table=51)})
    out["isolated debt without size"] = one(0, {0: pos(0, -5, 1)})
    several = {USER: account(-97000, low), B: account(0, iso), C: account(-49990, {1: pos(1000, table=51)}), A: account(10 ** 9, {0: pos(-3)})}
    out["several accounts"] = one(0, {}, accounts=several)
    out["several accounts, reached backwards"] = one(0, {}, accounts=dict(reversed(several.items())))
    for name in ("two isolated", "isolated and cross", "several accounts"):
        for share in (-1, 0, 37):
            out["%s, filled %d" % (name, share)] = dict(out[name], fills=[share])
        out[name + ", no event context"] = dict(out[name], contexts=False)
    out["DEX 3, its own account is low"] = named_dex(one(0, {}, accounts={A: account(-97000, low), B: account(-97000, low)}))
    out["DEX 3, own account in no danger"] = named_dex(out["several accounts"])
    out["DEX 3, own account allowed"] = named_dex(one(0, {}, accounts={A: account(-97000, low)}, immediate=[A]))
    # The size of an order. A notional of 10^11 (10^10 on testnet) at a price of 1000 is a size of 10^8 (10^7).
    for testnet, size in ((0, 10 ** 8), (1, 10 ** 7)):
        for change in (-1, 0, 1, 4):
            for sign in (1, -1):
                lots = sign * (size + change)
                out["testnet %d, size %d" % (testnet, lots)] = one(-lots * 1000, {0: pos(lots)}, testnet=testnet)
        big = one(-size * 1000, {0: pos(size)}, testnet=testnet)
        out["testnet %d, no cooldown" % testnet] = dict(big, cooldown=None)
        for since in (0, 1, 30 * SECOND - 1, 30 * SECOND, 30 * SECOND + 1, 86400 * SECOND, -SECOND):
            out["testnet %d, %d ns after the last" % (testnet, since)] = dict(big, last={USER: since})
    big = one(-10 ** 11, {0: pos(10 ** 8)}, last={USER: 5 * SECOND})
    for seconds in (0.0, 4.9999994, 4.9999995, 4.9999996, 5.0, 5.0000004, 5.0000005, 5.0000006, 5.5, 1e9, 1e13, 1e300, float("inf"), float("nan"), -0.0, -1.0):
        out["cooldown %r" % seconds] = dict(big, cooldown=seconds)
    huge = {0: pos(10 ** 9), 1: pos(-3 * 10 ** 9), 2: pos(10 ** 3)}
    out["two large and one small"] = one(-(10 ** 12 - 15 * 10 ** 10 + 7000), huge)
    out["two large, isolated"] = one(0, {0: pos(10 ** 9, -10 ** 12, 1), 1: pos(-3 * 10 ** 9, 15 * 10 ** 10, 1)})
    out["large, for two accounts"] = one(0, {}, accounts={USER: account(-10 ** 12, {0: pos(10 ** 9)}), C: account(-10 ** 12, {0: pos(10 ** 9)})},
                                         last={C: 3 * SECOND})
    out["size that a float cannot hold"] = one(-(2 ** 62 + 1), {0: pos(2 ** 62 + 1)}, marks=[1, 50, 7])
    out["notional at the limit"] = one(0, {0: pos((1 << 63) - 2, -((1 << 63) - 2), 1)}, marks=[1, 50, 7])
    out["notional above the limit"] = one(0, {0: pos((1 << 62), 0, 1)}, marks=[2, 50, 7])
    out["no price"] = one(-97000, {2: pos(100)}, marks=[1000])
    # The accounts with a borrow-lend side: mode 4, and mode 3 with its own switch.
    for mode in range(6):
        for kind in (0, 1, 2):
            out["mode %d, check %d" % (mode, kind)] = one(-97000, low, modes={USER: mode}, checks={USER: (kind, [7, 0], 0)})
        for skip in ((1, 0), (0, 1), (2, 2)):
            out["mode %d, skip %s" % (mode, skip)] = one(-97000, low, modes={USER: mode}, checks={USER: (2, None, 0)}, skip=skip)
    for mode in (3, 4):
        for name, tokens in (("no list", None), ("empty list", []), ("other tokens", [1, 2]), ("the quote token", [1, 2, 0])):
            for refused in (0, 1):
                out["mode %d, %s, refused %d" % (mode, name, refused)] = one(
                    -97000, low, modes={USER: mode}, checks={USER: (2, tokens, refused)}, refused=[B])
        out["mode %d, refused before" % mode] = one(-97000, low, modes={USER: mode}, checks={USER: (2, None, 1)}, refused=[B, USER])
        for reserves in ([], [1, 2], [1, 5, 9]):
            out["mode %d, reserves %s" % (mode, reserves)] = one(-97000, low, modes={USER: mode}, quote=5, reserves=reserves)
        for share in (-1, 0, 1, 50, 99):
            out["mode %d, filled %d" % (mode, share)] = one(-97000, low, modes={USER: mode}, checks={USER: (1, None, 0)}, fills=[share])
        for kind in (0, 1, 2):
            for paid in (2124, 2125, 2126):  # 2125 is what is missing
                out["mode %d, check %d brings %d" % (mode, kind, paid)] = one(
                    -97000, low, modes={USER: mode}, checks={USER: (kind, [1], 0)}, paid={USER: paid})
        out["mode %d, isolated" % mode] = one(-2500, {**iso, 1: pos(50, table=51)}, modes={USER: mode})
        out["mode %d, counters at the maximum" % mode] = one(-97000, low, modes={USER: mode}, checks={USER: (2, [0], 0)}, counts=[MOST] * 5, fills=[0])
        out["mode %d, several accounts" % mode] = one(0, {}, accounts=several, modes={USER: mode, C: mode}, checks={C: (2, [0], 1)}, fills=[0, 100])
    return {name: copy.deepcopy(c) for name, c in out.items()}


def drawn(seed):
    r = random.Random(5 * 10 ** 6 + seed)
    c = state.drawn(seed)
    if c["dex"]:
        # Undo the shift; the DEX is chosen below.
        c = state.shifted(c, -c["dex"])
        c["dex"] = 0
    if r.random() < 0.4:
        # Sizes around the limits for a partial order.
        largest = max(max([abs(row["cash"])] + [abs(v) for p in row["positions"].values() for v in (p["szi"], p["raw"])]) for row in c["accounts"].values())
        scale = max(s for s in (1, r.choice([10 ** 3, 10 ** 5, 10 ** 6])) if s * largest < 1 << 62)
        for row in c["accounts"].values():
            row["cash"] *= scale
            for p in row["positions"].values():
                p["szi"], p["raw"] = p["szi"] * scale, p["raw"] * scale
        c["orders"] = {}
        state.finish(c)
    users = sorted(c["accounts"])
    some = lambda share: [u for u in users if r.random() < share]  # noqa: E731
    c = market(
        c, scanned=some(0.9), immediate=some(0.1), quote=r.randint(0, 2), reserves=sorted(r.sample(range(4), r.randint(0, 3))),
        cooldown=r.choice([None, 0.0, 30.0, 30.0, r.uniform(0, 100)]), testnet=int(r.random() < 0.5), skip=(r.randint(0, 1), r.randint(0, 1)),
        modes={u: r.choice([0, 1, 2, 3, 4, 3, 4]) for u in users},
        checks={u: (r.randint(0, 2), r.choice([None, r.sample(range(4), r.randint(0, 3))]), int(r.random() < 0.3)) for u in users},
        refused=some(0.2), counts=[r.randint(0, 99) for _ in range(5)],
        last={u: r.choice([0, 30 * SECOND, r.randint(0, 100 * SECOND)]) for u in some(0.6)},
        fills=[r.choice([-1, 0, 100, 100, r.randint(1, 99)]) for _ in range(r.randint(1, 4))], contexts=r.random() < 0.8)
    more = random.Random(seed)
    c["paid"] = {u: more.choice([1000, 10 ** 9, 10 ** 15]) for u in users if more.random() < 0.4}
    return named_dex(c, r.randint(1, 5)) if r.random() < 0.4 else c


def every(count):
    cases = named()
    cases.update({"drawn %d" % seed: drawn(seed) for seed in range(count)})
    return cases


def case_line(c):
    first = lambda users: state.listed(list(users), lambda u: [u[0]])  # noqa: E731
    words = [state.case_line(c)] + first(c["scanned"]) + first(c["immediate"]) + [c["quote"]] + state.listed(c["reserves"], lambda t: [t])
    words += [-1 if c["cooldown"] is None else bits(c["cooldown"]), c["testnet"], *c["skip"]]
    words += state.listed(sorted(c["modes"].items()), lambda m: [m[0][0], m[1]])
    words += state.listed(sorted(c["checks"].items()), lambda m: [
        m[0][0], m[1][0], m[1][2], *([-1] if m[1][1] is None else state.listed(m[1][1], lambda t: [t]))])
    words += state.listed(sorted(c["paid"].items()), lambda m: [m[0][0], m[1]])
    words += first(c["refused"]) + c["counts"] + state.listed(sorted(c["last"].items()), lambda m: [m[0][0], m[1]])
    return " ".join(map(str, words + state.listed(c["fills"], lambda s: [s])))


def result_line(c, r):
    if "panic" in r:
        return "panic " + r["panic"]
    log = r["log"]
    # Each order is one call of the function that chooses the size, and its events are drained before the next.
    after = {"order": ("drain", 1)}
    for i, row in enumerate(log):
        if row[0] == "order":
            assert log[i + 1] == after["order"] and log[i - 1][0] == "close", "order of the calls"
    orders = [(*log[i - 1][1:], *row[3:]) for i, row in enumerate(log) if row[0] == "order"]
    assert sum(row[0] in ("close", "drain", "order") for row in log) == 3 * len(orders), "calls"
    checks = [row[1:] for row in log if row[0] == "check"]
    words = ["orders"] + state.listed(orders, lambda o: [o[0][0], *o[1:]]) + ["checks"] + state.listed(checks, lambda k: [k[0][0], k[1]])
    words += ["candidates"] + state.listed(r["candidates"], lambda u: [u[0]]) + ["partly"] + state.listed(r["touched"], lambda u: [u[0]])
    words += ["counts"] + r["counts"] + ["by-account"] + state.listed(sorted(r["counters"].items()), lambda m: [m[0][0], *m[1]])
    words += ["enabled", r["enabled"], "refused"] + state.listed(r["refused"], lambda u: [u[0]])
    return " ".join(map(str, words)) + " " + state.result_line(dict(events=[], alerts=r["alerts"], after=r["after"]))
