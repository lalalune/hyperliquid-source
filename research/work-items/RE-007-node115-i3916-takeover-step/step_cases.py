"""Cases for 0x2c300a0: those of the takeover itself and some more, with their one-line text form."""
import random
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-007-node115-i3916-backstop-takeover"))
import cases as state  # noqa: E402

USER, A, B, C, D = state.USER, state.A, state.B, state.C, state.D
account, base, finish, pos = state.account, state.base, state.finish, state.pos
MOST = (1 << 63) - 1


def step(c, **changes):
    return dict(c, next_trade=7000, contexts=True, decimals=[i % 7 for i in range(len(c["metas"]))], **changes)


def one(cash, positions, rich=10 ** 9, **changes):
    c = base(accounts={USER: account(cash, positions), A: account(rich)}, orders={}, liquidators=[], routes={}, fallback=A)
    c.update(changes)
    return finish(c)


def named():
    out = {name: step(c) for name, c in state.named().items()}
    out["no event context"] = dict(step(state.named()["two liquidators"]), contexts=False)
    out["trade number at the maximum"] = dict(step(state.named()["two liquidators"]), next_trade=(1 << 64) - 1)
    out["trade number reaches the maximum"] = dict(step(state.named()["two liquidators"]), next_trade=(1 << 64) - 2)
    more = {
        # value = cash + 1000 * 100: the price that leaves nothing, rounded down.
        "long, value 0": one(-100000, {0: pos(100)}),
        "long, value 99": one(-99901, {0: pos(100)}),
        "long, value 100": one(-99900, {0: pos(100)}),
        "long, value 101": one(-99899, {0: pos(100)}),
        "long, value -1": one(-100001, {0: pos(100)}),
        "long, value -100": one(-100100, {0: pos(100)}),
        "short, value 0": one(100000, {0: pos(-100)}),
        "short, value 99": one(100099, {0: pos(-100)}),
        "short, value 100": one(100100, {0: pos(-100)}),
        "short, value -1": one(99999, {0: pos(-100)}),
        "short, value -100": one(99900, {0: pos(-100)}),
        "short, value -101": one(99899, {0: pos(-100)}),
        # A short whose loss is more than the position is worth: the price would be below 0.
        "short without money": one(0, {0: pos(-100)}),
        "short in debt": one(-50000, {0: pos(-100)}),
        "short in debt, size 1": one(-50000, {0: pos(-1)}),
        "price below one": one(-1, {2: pos(3)}, marks=[1000, 50, 0]),
        "size above the notional": one(-7, {2: pos(7)}),
        "short and long, in debt": one(-60000, {0: pos(50), 1: pos(-400)}),
        # An isolated position that keeps its orders, and one without size that does not.
        "isolated position beside": one(-100000, {0: pos(100), 1: pos(5, -200, 1)}),
        "isolated row without size beside": one(-100000, {0: pos(100), 1: pos(0, 0, 1), 2: pos(0, 30, 1)}),
        # The notional less the value does not fit; with one lot the price then fails the notional test.
        "price at the limit": one(-MOST, {0: pos(1)}, MOST),
        "price at the limit, two lots": one(-MOST, {0: pos(2)}, MOST),
        "price above the limit": one(-MOST, {2: pos(1)}, MOST, marks=[1000, 50, 1]),
        "price above the limit, two lots": one(-MOST, {2: pos(2)}, MOST, marks=[1000, 50, 1]),
        "price above the limit, three lots": one(-MOST, {2: pos(3)}, MOST, marks=[1000, 50, 1]),
    }
    out.update({name: step(c) for name, c in more.items()})
    return out


def drawn(seed):
    r = random.Random(3 * 10 ** 6 + seed)
    return dict(step(state.drawn(seed)), next_trade=r.choice([0, r.randint(0, 10 ** 9)]), contexts=r.random() < 0.5)


def every(count):
    cases = named()
    cases.update({"drawn %d" % seed: drawn(seed) for seed in range(count)})
    return cases


def case_line(c):
    return " ".join(map(str, [state.case_line(c), c["next_trade"]] + state.listed(c["decimals"], lambda d: [d])))


def result_line(r):
    if "panic" in r:
        return "panic " + r["panic"]
    kinds = "".join({"ledger": "l", "cancel": "c", "fill": "f", "drain": "d"}[e[0]] for e in r["log"])
    n = {k: kinds.count(k) for k in "lcf"}
    assert kinds == "l" * n["l"] + "cd" * n["c"] + "fd" * n["f"], "order of events: " + kinds
    if "error" in r:
        assert not kinds, "events before an error"
        words = []
    else:
        words = ["numbers"] + state.listed(r["numbers"], lambda v: [v])
        words += ["ledger"] + state.listed([e[1:] for e in r["log"] if e[0] == "ledger"], lambda e: [
            e[0][0], e[1], e[2], e[3]] + state.listed(e[4], lambda p: [p[0], p[1]]))
        words += ["cancelled"] + state.listed([e[1] for e in r["log"] if e[0] == "cancel"], lambda v: [v])
        words += ["fills"] + state.listed([e[1:] for e in r["log"] if e[0] == "fill"], lambda f: [
            f[0], f[1][0], f[2], f[3][0], *f[4:]])
        r = dict(r, events=[])
    return " ".join(map(str, words + ["next-trade", r["next_trade"], state.result_line(r)]))
