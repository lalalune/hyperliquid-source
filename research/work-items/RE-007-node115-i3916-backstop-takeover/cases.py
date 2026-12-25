"""Cases for 0x4473d10 and the one-line text form that verify.py and the Rust test share."""
import copy
import random

USER, A, B, C, D = (bytes([v]) * 20 for v in (0x55, 0x11, 0x99, 0x33, 0xE0))
BIG = 1 << 62


def pos(szi, raw=0, iso=0, lev=10, table=50, entry=7, fund=(1, 2, 3)):
    return dict(iso=iso, lev=lev, raw=raw, szi=szi, fund=list(fund), entry=entry, table=table)


def account(cash, positions=None, other=(1, 2, 3)):
    return dict(cash=cash, positions=positions or {}, other=list(other))


def order(size, lev, px=990, value=(100000, 0), qty=(100, 0)):
    return dict(px=px, value=list(value), qty=list(qty), size=size, lev=lev)


def finish(c):
    """Aggregates that a consistent clearinghouse would have: open interest and accounts with positions."""
    c["absolute"] = {}
    for row in c["accounts"].values():
        for asset, p in row["positions"].items():
            c["absolute"][asset] = min(c["absolute"].get(asset, 0) + abs(p["szi"]), (1 << 63) - 1)
    c["active"] = sorted(u for u, row in c["accounts"].items() if any(p["szi"] for p in row["positions"].values()))
    return c


def base(**changes):
    c = dict(
        metas=[(50, 0), (51, 0), (50, 1)], dex=0, marks=[1000, 50, 7], max_leverage=20,
        tables={50: [(0, 20, 0)], 51: [(0, 10, 0), (100000, 5, 10000)]},
        accounts={USER: account(-97000, {0: pos(100), 1: pos(-50, table=51)}, (5, 6, 7)),
                  A: account(10 ** 9, {0: pos(-3)})},
        orders={USER: dict(aggregate=20000, assets={0: order(100, 10)}),
                A: dict(aggregate=30000, assets={0: order(-3, 10), 1: order(0, 10, 50, (500, 900), (10, 18))})},
        touched=[C], reserve=10 ** 6, next_id=41, liquidators=[A, B], routes={1: B}, fallback=A, user=USER, isolated=None)
    c = copy.deepcopy(c)
    c.update(changes)
    return c


def named():
    out = {}

    def case(name, edit=None, **changes):
        c = base(**changes)
        if edit:
            edit(c)
        out[name] = finish(c)

    def cash(user, value):
        return lambda c: c["accounts"].setdefault(user, account(0)).update(cash=value)

    case("two liquidators")
    case("one liquidator", routes={})
    case("healthy", cash(USER, -90000))
    # Backstop margin: 100000 * 2 / 120 + 2500 * 2 / 60 = 1666 + 83; value = cash + 97500.
    case("at the backstop margin", cash(USER, -97500 + 1749))
    case("one below the backstop margin", cash(USER, -97500 + 1748))
    case("no account", lambda c: c["accounts"].pop(USER))
    case("value zero", cash(USER, -97500))
    case("bankrupt, empty liquidator refuses", cash(USER, -107000))
    case("bankrupt, funded liquidators", lambda c: (cash(USER, -107000)(c), cash(B, 10 ** 6)(c)))
    case("bankrupt beyond the reserve", lambda c: (cash(USER, -107000)(c), cash(B, 10 ** 6)(c)), reserve=5)
    case("liquidator at zero after", lambda c: (cash(A, 3000 - 0)(c),), routes={})
    for value in (2499, 2500, 2501, 2512, 2999, 3000):
        case("liquidator cash %d" % value, cash(A, value), routes={})
    case("liquidator isolated with size", lambda c: c["accounts"][A]["positions"][0].update(iso=1))
    case("liquidator isolated with balance", lambda c: c["accounts"][A]["positions"][0].update(iso=1, szi=0, raw=4))
    case("liquidator isolated and empty", lambda c: c["accounts"][A]["positions"][0].update(iso=1, szi=0))
    case("second liquidator isolated", lambda c: c["accounts"].update({B: account(50, {1: pos(5, 9, 1)})}))
    case("cross debt without positions", lambda c: c["accounts"][USER].update(cash=-40, positions={}))
    case("cross debt, flat rows only", lambda c: c["accounts"][USER].update(cash=-40, positions={0: pos(0), 1: pos(0)}))
    case("cross debt, no liquidator list", lambda c: c["accounts"][USER].update(cash=-40, positions={}), liquidators=[])
    case("no liquidator list", liquidators=[])
    case("liquidator appears twice", liquidators=[A, A])
    case("route outside the list", routes={0: C, 1: D}, liquidators=[A])
    case("route outside the list, funded", lambda c: (cash(C, 10 ** 6)(c), cash(D, 10 ** 6)(c)), routes={0: C, 1: D}, liquidators=[A])
    for raw, name in ((-6990, "isolated"), (-7000, "isolated at zero"), (-7100, "isolated bankrupt"), (-6000, "isolated healthy")):
        case(name, lambda c: c["accounts"][USER]["positions"].update({2: pos(1000, raw, 1)}), isolated=2)
        case(name + ", cross requested", lambda c: c["accounts"][USER]["positions"].update({2: pos(1000, raw, 1)}))
    case("isolated short", lambda c: c["accounts"][USER]["positions"].update({2: pos(-1000, 7010, 1)}), isolated=2)
    case("isolated debt without size", lambda c: c["accounts"][USER]["positions"].update({2: pos(0, -5, 1)}), isolated=2)
    case("isolated asset is cross", isolated=0)
    case("isolated asset is absent", isolated=2)
    case("only isolated is low, cross requested", lambda c: (
        cash(USER, 0)(c), c["accounts"][USER]["positions"].update({2: pos(1000, -6990, 1)})))
    case("user is a liquidator", liquidators=[A, USER])
    case("user takes its own positions", lambda c: cash(USER, -97400)(c), routes={0: USER}, liquidators=[A])
    case("no price for a cross asset", marks=[1000])
    case("no price for an isolated asset, cross requested",
         lambda c: c["accounts"][USER]["positions"].update({2: pos(1000, -6990, 1)}), marks=[1000, 50])
    case("negative price", marks=[-1, 50, 7])
    case("price zero", lambda c: cash(USER, -1)(c), marks=[0, 0, 7])
    case("custom table missing", lambda c: c["accounts"][USER]["positions"][0].update(table=77))
    case("asset outside the universe", lambda c: c.update(metas=c["metas"][:1]))
    case("empty universe", metas=[], liquidators=[A, B])
    case("reserve untouched at value zero", cash(USER, -97500), reserve=0)
    case("identifier at the maximum", next_id=(1 << 64) - 1)
    case("size saturates", lambda c: (c["accounts"][A]["positions"].update({0: pos((1 << 63) - 50)}),), routes={}, marks=[0, 50, 7])
    case("size saturates in debt", lambda c: (c["accounts"][A]["positions"].update({0: pos((1 << 63) - 50)}),
                                              cash(USER, 2400)(c)), routes={}, marks=[0, 50, 7])
    case("liquidator balance saturates", lambda c: (cash(A, (1 << 63) - 10)(c), c["accounts"][USER]["positions"].update(
        {0: pos(-100)}), cash(USER, 103000)(c)), routes={})
    # Gross notional above 2^64: the total saturates, and the row and record sums stay in range.
    gross = {0: pos(6 * 10 ** 15 + 2 * 10 ** 14), 1: pos(-124 * 10 ** 15), 2: pos(885 * 10 ** 15)}
    case("total notional saturates", lambda c: c["accounts"].update({USER: account(-(885 * 7 * 10 ** 15), gross), A: account(10 ** 9)}), routes={})
    # A long worth 9.2e18 at the mark and a balance of 9e18: ntl + cash does not fit.
    case("record value saturates", lambda c: c["accounts"].update(
        {USER: account(-9 * 10 ** 18, {0: pos(9 * 10 ** 15), 1: pos(-18 * 10 ** 16)}), A: account(9 * 10 ** 18)}), routes={})
    out["dex 3"] = shifted(out["two liquidators"], 3)
    for n in (20, 21, 40, 64, 65, 70):
        marks = [100 + 3 * i for i in range(n)]
        held = min(n, 64)
        rows = {i: pos((-1) ** i * (5 + i % 7), lev=5) for i in range(held)}
        value = sum(marks[i] * p["szi"] for i, p in rows.items())
        for debt in (3, -400):
            out["universe of %d, value %d" % (n, debt)] = finish(base(
                metas=[(50, 0)] * n, marks=marks, routes={i: (A, B, C)[i % 3] for i in range(0, n, 2)},
                accounts={USER: account(debt - value, rows), A: account(10 ** 9), B: account(10 ** 8), C: account(10 ** 7)},
                orders={}))
    return out


def shifted(c, dex):
    c = copy.deepcopy(c)
    move = dex * 10000
    c["dex"] = dex
    for row in c["accounts"].values():
        row["positions"] = {a + move: p for a, p in row["positions"].items()}
    for ledger in c["orders"].values():
        ledger["assets"] = {a + move: r for a, r in ledger["assets"].items()}
    c["routes"] = {a + move: u for a, u in c["routes"].items()}
    if c["isolated"] is not None:
        c["isolated"] += move
    return finish(c)


def drawn(seed):
    r = random.Random(seed)
    n = r.randint(1, 7)
    wide = r.random() < 0.25
    top = 10 ** 12 if wide else 10 ** 5
    marks = [r.choice([1, 7, r.randint(1, 5000), r.randint(1, top)]) for _ in range(n)]
    metas = [(r.choice([50, 51, 3]), int(r.random() < 0.2)) for _ in range(n)]
    tables = {50: [(0, 20, 0)], 51: [(0, 10, 0), (r.randint(1, 10 ** 6), 5, r.randint(0, 5000))]}
    pool = [A, B, C, D]

    def rows(share, isolated):
        found = {}
        for asset in range(n):
            if r.random() < share:
                size = r.choice([0, 1, -1, r.randint(-500, 500), r.randint(-10 ** 6, 10 ** 6)])
                iso = int(r.random() < isolated)
                ntl = marks[asset] * size
                raw = -ntl + r.randint(-abs(ntl) // 50 - 3, abs(ntl) // 50 + 3) if iso else 0
                found[asset] = pos(size, raw, iso, r.randint(1, 20), metas[asset][0], r.randint(0, 99),
                                   [r.randint(-9, 9) for _ in range(3)])
        return found

    accounts = {}
    mine = rows(0.8, 0.25)
    held = sum(marks[a] * p["szi"] for a, p in mine.items() if not p["iso"])
    gross = sum(marks[a] * abs(p["szi"]) for a, p in mine.items() if not p["iso"])
    accounts[USER] = account(-held + r.randint(-gross // 40 - 5, gross // 60 + 1), mine)
    for user in pool:
        if r.random() < 0.7:
            theirs = rows(0.5, 0.04)
            owed = sum(marks[a] * p["szi"] for a, p in theirs.items())
            accounts[user] = account(-owed + r.choice([0, 100, 10 ** 6, 10 ** 15, 10 ** 17]), theirs)
    keys = list(accounts)
    r.shuffle(keys)
    accounts = {u: accounts[u] for u in keys}
    orders = {}
    for user, row in accounts.items():
        if r.random() < 0.6:
            assets = {}
            for asset in range(n):
                if r.random() < 0.6:
                    p = row["positions"].get(asset)
                    qty = [r.randint(0, 900), r.randint(0, 900)]
                    assets[asset] = order(p["szi"] if p else 0, p["lev"] if p else r.randint(1, 20), marks[asset],
                                          [q * marks[asset] for q in qty], qty)
            orders[user] = dict(aggregate=10 ** 17 + r.randint(0, 999), assets=assets)
    isolated = [a for a, p in mine.items() if p["iso"]]
    c = dict(metas=metas, dex=0, marks=marks, max_leverage=r.choice([5, 20, 50]), tables=tables, accounts=accounts, orders=orders,
             touched=sorted(r.sample(pool, r.randint(0, 2))), reserve=r.choice([0, 100, 10 ** 15]), next_id=r.randint(0, 10 ** 6),
             liquidators=r.sample(pool, r.randint(0, 4)), routes={a: r.choice(pool) for a in range(n) if r.random() < 0.5},
             fallback=r.choice(pool), user=USER, isolated=r.choice(isolated) if isolated and r.random() < 0.5 else None)
    finish(c)
    return shifted(c, r.randint(1, 9)) if r.random() < 0.3 else c


def every(count):
    cases = named()
    cases.update({"drawn %d" % seed: drawn(seed) for seed in range(count)})
    return cases


# -- one line per case: numbers only, a repeated-byte account is its byte -----------------------
def listed(rows, form):
    return [len(rows)] + [v for row in rows for v in form(row)]


def case_line(c):
    words = [c["dex"], c["max_leverage"]]
    words += listed(c["metas"], list) + listed(c["marks"], lambda v: [v])
    words += listed(sorted(c["tables"].items()), lambda t: [t[0]] + listed(t[1], list))
    words += listed(list(c["accounts"].items()), lambda a: [a[0][0], a[1]["cash"]] + listed(sorted(a[1]["positions"].items()), lambda p: [
        p[0], p[1]["iso"], p[1]["lev"], p[1]["raw"], p[1]["szi"], *p[1]["fund"], p[1]["entry"], p[1]["table"]]))
    words += listed(list(c["orders"].items()), lambda o: [o[0][0], o[1]["aggregate"]] + listed(sorted(o[1]["assets"].items()), lambda r: [
        r[0], r[1]["px"], *r[1]["value"], *r[1]["qty"], r[1]["size"], r[1]["lev"]]))
    words += listed(sorted(c["absolute"].items()), list)
    words += listed(c["active"], lambda u: [u[0]]) + listed(c["touched"], lambda u: [u[0]])
    words += [c["reserve"], c["next_id"]] + listed(c["liquidators"], lambda u: [u[0]])
    words += listed(sorted(c["routes"].items()), lambda t: [t[0], t[1][0]])
    words += [c["fallback"][0], c["user"][0], -1 if c["isolated"] is None else c["isolated"]]
    return " ".join(map(str, words))


def result_line(r):
    if "panic" in r:
        return "panic " + r["panic"]
    if "error" in r:
        tag, *rest = r["error"]
        if tag == 0x21:
            head = ["not-below", rest[0][0], rest[2] if rest[1] else -1]
        elif tag == 0x22:
            head = ["isolated", rest[0]]
        else:
            assert tag == 0x23, "unknown error %#x" % tag
            head = ["underwater"]
    else:
        head = ["ok"] + listed(r["events"], lambda e: [-1 if e["isolated"] is None else e["isolated"], e["id"], e["ntl"], e["value"],
                                                       e["liquidator"][0], e["user"][0]] + listed(e["taken"], list))
    a = r["after"]
    head += ["saturated", int(bool(r["alerts"])), "accounts"]
    # A cross row has no isolated balance; the target leaves that word unwritten.
    head += listed(sorted(a["accounts"].items()), lambda u: [u[0][0], u[1]["cash"], u[1]["count"]] + listed(
        sorted(u[1]["positions"].items()), lambda p: [p[0], p[1]["iso"], p[1]["lev"], p[1]["raw"] if p[1]["iso"] else 0, p[1]["szi"],
                                                      *p[1]["fund"], p[1]["entry"], p[1]["table"]]))
    head += ["orders"] + listed(sorted(a["orders"].items()), lambda o: [o[0][0], o[1]["aggregate"]] + listed(
        sorted(o[1]["assets"].items()), lambda x: [x[0], x[1]["size"], x[1]["lev"]]))
    head += ["open-interest"] + listed(sorted(a["absolute"].items()), list)
    head += ["active"] + listed(a["active"], lambda u: [u[0]]) + ["touched"] + listed(a["touched"], lambda u: [u[0]])
    return " ".join(map(str, head + ["adl-shortfall-remaining", a["reserve"], "next", a["next_id"]]))
