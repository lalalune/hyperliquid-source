"""Cases for the whole risk step, and their one-line text form that the Rust test reads."""
import copy
import random

import market_cases
import risk_cases
from adl_cases import state
from backstop import dex_address
from market import SECOND, bits

USER, A, B, C, D = state.USER, state.A, state.B, state.C, state.D
account, pos = state.account, state.pos
FIRST = 0x40  # the first byte of the address of a named DEX's own account


def whole(c, **changes):
    """Fill in what the later parts read. `c` has the format of the deleveraging cases."""
    c = dict(dict(scanned=[], quote=0, reserves=[0], cooldown=30.0, testnet=0, skip=(0, 0), modes={}, checks={}, paid={}, refused=[],
                  counts=[1, 2, 3, 4, 5], last={}, fills=[100], mode_byte=0, half_life=3600.0, slippage=0.05, since_any=60 * SECOND, scales=0, triggers={}, abstraction=0, accepted=0), **c)
    c.update(changes)
    return c


def owned(c, old=None):
    """Make `old` the own account of the named DEX."""
    own = dex_address(c["dex"])
    name = lambda u: own if u == old else u  # noqa: E731
    out = dict(c)
    for key in ("accounts", "orders", "modes", "checks", "paid", "last"):
        out[key] = {name(u): v for u, v in c[key].items()}
    for key in ("scanned", "touched", "active", "refused", "immediate"):
        out[key] = sorted(map(name, c[key]))
    out["triggers"] = {local: (mid, [(name(u), *rest) for u, *rest in orders]) for local, (mid, orders) in c["triggers"].items()}
    d = c["distributor"]
    out["distributor"] = dict(d, routes=[(name(u), rate) for u, rate in d["routes"]], remainder=name(d["remainder"]), deployer=name(d["deployer"]),
                              recipient=d["recipient"] and name(d["recipient"]))
    return out


def plain(accounts, dex=0, marks=(1000, 50, 7), prices=None, **changes):
    c = state.finish(state.base(accounts=accounts, orders={}, liquidators=[], routes={}, fallback=A, touched=[], marks=list(marks)))
    if dex:
        c = state.shifted(c, dex)
    fields = {key: changes.pop(key) for key in ("enabled", "immediate", "since", "quiet", "scan_all", "contexts") if key in changes}
    c = risk_cases.step(dict(c, prices=list(prices or marks), enabled=0, immediate=[], checked=[]), **fields)
    c = whole(c, **changes)
    return owned(c, A) if dex else c


def named():
    out = {name: whole(c) for name, c in risk_cases.named().items()}
    low = {0: pos(100), 1: pos(-50, table=51)}  # 97500 net, maintenance 2500 + 125, backstop two thirds of that
    several = {USER: account(-97000, low), B: account(0, {0: pos(100, -99900, 1), 2: pos(-1000, 7010, 1)}), C: account(-49990, {1: pos(1000, table=51)}),
               A: account(10 ** 9, {0: pos(-3), 1: pos(40, table=51)})}
    for dex in (0, 3):
        out["several, DEX %d" % dex] = plain(several, dex)
        for fill in (-1, 0, 30):
            out["several, DEX %d, filled %d" % (dex, fill)] = plain(several, dex, fills=[fill])
        for mode in (1, 2):
            out["several, DEX %d, mode %d" % (dex, mode)] = plain(several, dex, mode_byte=mode, fills=[0])
        out["several, DEX %d, fee scales" % dex] = plain(several, dex, scales=1)
        out["several, DEX %d, quiet" % dex] = plain(several, dex, quiet=1)
    # The sales of the DEX's own account.
    own = {A: account(10 ** 12, {0: pos(1000), 1: pos(-1234567, table=51), 2: pos(0)}), B: account(10, {0: pos(-1)})}
    for name, changes in {
        "no half-life": dict(half_life=None), "half-life 0": dict(half_life=0.0), "half-life 0, no time": dict(half_life=0.0, since_any=0),
        "no time": dict(since_any=0), "time runs back": dict(since_any=-SECOND), "half-life as long as the time": dict(half_life=60.0),
        "half-life just shorter": dict(half_life=59.999), "half-life just longer": dict(half_life=60.001),
        "half-life below 0": dict(half_life=-1.0), "half-life infinite": dict(half_life=float("inf")),
        "half-life not a number": dict(half_life=float("nan")), "one nanosecond": dict(since_any=1),
        "slippage 0": dict(slippage=0.0), "slippage 1": dict(slippage=1.0), "slippage 2": dict(slippage=2.0), "slippage below 0": dict(slippage=-0.5),
        "slippage huge": dict(slippage=1e300), "slippage not a number": dict(slippage=float("nan")), "slippage fine": dict(slippage=0.00049),
        "slippage huge below 0": dict(slippage=-1e300), "slippage infinite": dict(slippage=float("inf")),
        "decimals 0, 4 and 6": dict(decimals=[0, 4, 6], slippage=0.00049), "decimals 6, 0 and 2": dict(decimals=[6, 0, 2], slippage=0.00049),
        "mode 1": dict(mode_byte=1), "mode 2": dict(mode_byte=2),
    }.items():
        out["own positions, " + name] = plain(own, 3, **changes)
    for marks in ((123456789, 98765, 12), (12_000_000, 11_999_999, 7), (12_000_001, 6_000_000, 7), (99_999_999, 100_000_000, 7), (1, 2, 3), (10 ** 11, 10 ** 9, 7)):
        out["own positions, marks %d %d" % marks[:2]] = plain(own, 3, marks=marks)
        out["own positions, marks %d %d, no half-life" % marks[:2]] = plain(own, 3, marks=marks, half_life=None)
    large = {A: account(1 << 60, {0: pos(10 ** 10), 1: pos(-(10 ** 11), table=51), 2: pos(10 ** 6, 5, 1)})}
    for decimals in ([0, 0, 0], [3, 5, 1], [6, 6, 6]):
        # Safe prices: the other account has no position here.
        out["own positions, prices of many digits, decimals %d" % decimals[0]] = plain(
            {A: account(1 << 50, {0: pos(1000), 1: pos(-1234567, table=51), 2: pos(17)})}, 3, marks=(1234567, 98765432, 999995), decimals=decimals)
    # The highest price on a tick of 1: there is no next tick.
    out["own positions, highest price, decimals 6"] = plain({A: account(1 << 50, {0: pos(1000)})}, 3, decimals=[6, 6, 6], slippage=-1e300)
    out["own positions, above the largest order"] = plain(large, 3, half_life=None)
    out["own positions, large"] = plain(large, 3)
    out["own positions on the main DEX"] = plain({dex_address(0): account(10 ** 9, {0: pos(5)})}, 0)
    # Taken over and sold in the same step.
    taken = {A: account(10 ** 9, {}), USER: account(-99990, {0: pos(100)}), B: account(49990 * 2, {1: pos(-2000, table=51)})}
    for fill in (-1, 0, 50, 100):
        out["taken over, then sold, filled %d" % fill] = plain(taken, 3, fills=[fill], half_life=None)
    out["taken over, then sold, more later"] = plain(taken, 3, fills=[0], since_any=600 * SECOND)
    for mode in (3, 4):
        out["mode %d account, then taken over" % mode] = plain(taken, 3, fills=[0], modes={USER: mode}, checks={USER: (2, [0], 1)})
    # Stored orders that the new marks trigger, for every class of the owner.
    for dex in (0, 3):
        for token in (0, 2):
            for on in (0, 1):
                for skip in ((0, 0), (1, 0), (0, 1)):
                    orders = [(u, 100 + i, i % 2, -10, 0) for i, u in enumerate((USER, B, C, A, bytes([0x71]) * 20, bytes([0x72]) * 20, D))]
                    modes = dict(zip((USER, B, C, A, bytes([0x71]) * 20, bytes([0x72]) * 20), range(6)))
                    out["triggered, DEX %d, token %d, abstraction %d, switches %d %d" % (dex, token, on, *skip)] = plain(
                        several, dex, quote=token, abstraction=on, skip=skip, modes=modes, triggers={0: (1001, orders), 2: (8, orders[::-1])}, reserves=[])
    order = (USER, 5, 1, -10, 0)
    out["triggered, one owner with a class"] = plain(several, 3, modes={USER: 3}, triggers={0: (999, [order])})
    out["triggered, another owner with a class"] = plain(several, 3, modes={B: 3}, triggers={0: (999, [order])})
    out["triggered, count at the maximum"] = plain(several, 3, modes={USER: 4}, triggers={0: (999, [order])}, accepted=(1 << 64) - 1)
    out["triggered, the switch goes off meanwhile"] = plain(several, 3, modes={USER: 2, B: 2}, abstraction=1, quote=1, triggers={
        0: (999, [(USER, 5, 1, -10, 1), (B, 6, 1, 10, 0)])})
    for kind in range(6):
        out["triggered, result %d" % kind] = plain(several, 3, triggers={0: (999, [(USER, 5, kind, 40, 0), (B, 6, 1, 10, 0)]), 1: (50, [])})
    out["triggered, below maintenance only then"] = plain(
        {USER: account(-97000, {0: pos(100)}), A: account(10 ** 9, {})}, 3, triggers={0: (999, [(USER, 5, 1, 1000, 0)])}, marks=(1000, 50, 7))
    out["triggered, above maintenance only then"] = plain(
        {USER: account(-99400, {0: pos(100)}), A: account(10 ** 9, {})}, 3, triggers={0: (999, [(USER, 5, 1, -90, 0)])}, marks=(1000, 50, 7))
    return {name: copy.deepcopy(c) for name, c in out.items()}


def with_triggers(c, r):
    """Up to four triggered orders on some of the books."""
    users = sorted(c["accounts"]) + [bytes([0x71]) * 20]
    triggers, oid = {}, 0
    for local in range(len(c["metas"])):
        if r.random() < 0.4:
            orders = []
            for _ in range(r.randint(0, 4)):
                oid += r.randint(1, 9)
                orders.append((r.choice(users), oid, r.choice([1, 1, 1, 0, 2, 3, 4, 5]), r.randint(-200, 200), int(r.random() < 0.1)))
            triggers[local] = r.randint(1, 5000), orders
    return dict(c, triggers=triggers, abstraction=r.randint(0, 1), accepted=r.randint(0, 9))


def drawn(seed):
    r = random.Random(7 * 10 ** 6 + seed)
    c = risk_cases.drawn(seed)
    users = sorted(c["accounts"])
    some = lambda share: [u for u in users if r.random() < share]  # noqa: E731
    c = whole(
        c, enabled=int(r.random() < 0.5), quote=r.randint(0, 2), reserves=sorted(r.sample(range(4), r.randint(0, 3))),
        cooldown=r.choice([None, 0.0, 30.0]), testnet=0, skip=(r.randint(0, 1), r.randint(0, 1)),
        modes={u: r.choice([0, 1, 2, 3, 4]) for u in users},
        checks={u: (r.randint(0, 2), r.choice([None, r.sample(range(4), r.randint(0, 3))]), int(r.random() < 0.3)) for u in users},
        paid={u: r.choice([1000, 10 ** 9]) for u in users if r.random() < 0.3}, refused=some(0.2), counts=[r.randint(0, 99) for _ in range(5)],
        last={u: r.choice([0, 30 * SECOND, r.randint(0, 100 * SECOND)]) for u in some(0.6)},
        fills=[r.choice([-1, 0, 0, 100, r.randint(1, 99)]) for _ in range(r.randint(1, 4))],
        mode_byte=r.choice([0, 0, 0, 1, 2]), half_life=r.choice([None, 0.0, 60.0, 3600.0, r.uniform(1, 1000)]),
        slippage=r.choice([0.0, 0.05, 0.1, r.random()]), since_any=r.choice([0, 3 * SECOND, r.randint(0, 1000 * SECOND)]), scales=r.randint(0, 1))
    c = with_triggers(c, r)
    if not c["dex"]:
        return c
    return owned(c, r.choice(users) if users and r.random() < 0.8 else None)


def mixed(seed):
    """Accounts on every side of the three limits at once: below 0, below backstop margin, below maintenance, above."""
    r = random.Random(11 * 10 ** 6 + seed)
    marks = [r.randint(500, 5000), r.randint(20, 80), r.randint(5, 12)]
    accounts = {A: account(10 ** 12, {0: pos(r.choice([0, 0, 7000, -7000])), 1: pos(r.choice([0, -90000]), table=51)})}
    accounts[D] = account(10 ** 12, {0: pos(r.choice([-1, 1]) * 40000), 1: pos(r.choice([-1, 1]) * 900000, table=51)})
    for user in (USER, B, C, bytes([0x77]) * 20):
        szi, other = r.choice([-1, 1]) * r.randint(100, 20000), r.choice([0, 0, 1000, -1000])
        ntl = abs(szi) * marks[0] + abs(other) * marks[1]
        # Table 50 asks for a hundredth of the notional or more here, a backstop for two thirds of that.
        value = int(ntl * r.choice([-0.01, -0.002, 0.003, 0.005, 0.015, 0.018, 0.03, 0.5]))
        positions = {0: pos(szi)}
        if other:
            positions[1] = pos(other, table=51)
        if r.random() < 0.25:
            positions = {0: pos(szi, value - szi * marks[0], 1)}
            accounts[user] = account(r.randint(0, 10 ** 6), positions)
        else:
            accounts[user] = account(value - szi * marks[0] - other * marks[1], positions)
    c = plain(accounts, r.choice([0, 3, 3, 3]), marks, [px + r.randint(-3, 3) for px in marks], enabled=1, reserve=r.choice([0, 10 ** 5, 10 ** 9]), fills=[r.choice([-1, 0, 40, 100])],
                 half_life=r.choice([None, 60.0, 600.0]), slippage=r.choice([0.0, 0.05]), mode_byte=r.choice([0, 0, 0, 1]), quiet=r.randint(0, 1),
                 since_any=r.randint(0, 100 * SECOND), cooldown=r.choice([None, 30.0]), last={user: r.choice([0, 60 * SECOND]) for user in (USER, C)})
    c["modes"] = {user: r.randint(0, 5) for user in sorted(c["accounts"]) if r.random() < 0.7}
    return with_triggers(c, r)


def every(count):
    cases = named()
    cases.update({"mixed %d" % seed: mixed(seed) for seed in range(count // 2)})
    cases.update({"drawn %d" % seed: drawn(seed) for seed in range(count)})
    return cases


def float_or(value):
    return -1 if value is None else bits(value)


def case_line(c):
    # The market part's line without its first part, which is the same as the risk step's.
    rest = market_cases.case_line(c)
    first = state.case_line(c)
    assert rest.startswith(first)
    words = [risk_cases.case_line(c), rest[len(first) + 1:]]
    words += [c["since_any"], c["quiet"], c["mode_byte"], float_or(c["half_life"]), bits(c["slippage"]), int(c["scales"])] + c["decimals"]
    words += [c["abstraction"], c["accepted"]] + state.listed(sorted(c["triggers"].items()), lambda t: [
        t[0], t[1][0], *state.listed(t[1][1], lambda o: [o[0][0], *o[1:]])])
    return " ".join(map(str, words))


def words_of(row):
    out = []
    for value in row:
        if isinstance(value, bytes):
            out.append(value[0])
        elif isinstance(value, (list, tuple)):
            out += [len(value)] + words_of(value)
        else:
            out.append(-1 if value is None else value)
    return out


def result_line(c, r):
    """The calls in their order, then what the step found and changed."""
    if "panic" in r:
        return "panic " + r["panic"]
    if r["early"]:
        return "early"
    words, parts, attempts = [], {}, []
    for row in r["log"]:
        if row[0] in ("scan", "candidates"):
            parts[row[0]] = row[1]
        elif row[0] == "takeover":
            attempts.append(list(row[1:]))
        elif row[0] == "status" and len(row) > 1:
            attempts[-1].append(row[1])
        elif row[0] != "deleveraged":
            # A takeover's fill has more words than one of auto-deleveraging.
            words += words_of(("taken", *row[1:]) if row[0] == "fill" and len(row) > 5 else row)
    first = lambda users: [u[0] for u in users]  # noqa: E731
    words += ["scanned", *words_of([first(parts["scan"])]), "candidates", *words_of([first(parts["candidates"])])]
    words += ["attempts", len(attempts)] + [w for row in attempts for w in words_of(row)]
    words += ["collected", *words_of([r["collected"]]), "payments", len(r["payments"]), *[w for row in r["payments"] for w in words_of(row)]]
    words += ["fee-value", r["fee_value"], "liquidations", r["liquidations"], "next-trade", r["next_trade"], "partly", *words_of([first(r["touched"])])]
    words += ["counts", *r["counts"], "by-account"] + state.listed(sorted(r["counters"].items()), lambda m: [m[0][0], *m[1]])
    words += ["enabled", r["enabled"], "refused", *words_of([first(r["refused"])])]
    words += ["accepted", r["accepted"][0]] + state.listed(sorted(r["accepted"][1].items()), lambda m: [m[0][0], m[1]])
    return " ".join(map(str, words)) + " " + state.result_line(dict(events=[], alerts=r["alerts"], after=r["after"]))
