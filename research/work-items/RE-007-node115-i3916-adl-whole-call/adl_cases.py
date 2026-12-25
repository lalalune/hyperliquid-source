"""Cases for 0x446c200. The clearinghouse part has the format of the backstop takeover's cases."""
import copy
import random

from adl import state

USER, A, B, C, D = state.USER, state.A, state.B, state.C, state.D
pos, account = state.pos, state.account


def base(**changes):
    c = dict(
        metas=[(50, 0), (51, 0), (50, 1)], dex=0, marks=[1000, 50, 7], max_leverage=20, tables={50: [(0, 20, 0)], 51: [(0, 10, 0)]},
        accounts={USER: account(-107000, {0: pos(100), 1: pos(-50, table=51)}),
                  A: account(10 ** 6, {0: pos(-60, entry=90000), 1: pos(80, table=51, entry=1000)}),
                  B: account(10 ** 6, {0: pos(-70, entry=100000)}), C: account(500, {1: pos(9, table=51, entry=400)}),
                  D: account(10 ** 5, {0: pos(30, entry=25000)})},
        orders={A: dict(aggregate=30000, assets={0: state.order(-60, 10), 1: state.order(80, 10, 50)})},
        touched=[C], reserve=0, next_id=41, liquidators=[], routes={}, fallback=A, user=USER, isolated=None,
        prices=None, enabled=1, mode=1, immediate=[], checked=None)
    c = copy.deepcopy(c)
    c.update(changes)
    return c


def finish(c):
    state.finish(c)
    if c["prices"] is None:
        c["prices"] = list(c["marks"])
    if c["checked"] is None:
        c["checked"] = sorted(c["accounts"])
    return c


def named():
    out = {}

    def case(name, edit=None, **changes):
        c = base(**changes)
        if edit:
            edit(c)
        out[name] = finish(c)

    def cash(value):
        return lambda c: c["accounts"][USER].update(cash=value)

    def isolated(raw, szi=1000, holder=-3000, more=None):
        def edit(c):
            c["accounts"][USER] = account(5000, {2: pos(szi, raw, 1)})
            c["accounts"][A]["positions"][2] = pos(holder, entry=abs(holder) * 7)
            if more:
                more(c)
        return edit

    case("triggered")
    case("messages off", mode=2)
    case("healthy", cash(-90000))
    case("value zero", cash(-97500))
    # The shortfall is 107000 - 97500 = 9500.
    for left in (9499, 9500, 9501):
        case("shortfall allowance %d" % left, reserve=left)
    case("immediate account", reserve=10 ** 9, immediate=[USER])
    case("immediate account that is healthy", cash(0), reserve=10 ** 9, immediate=[USER, A])
    case("only checked accounts count", checked=[A, B])
    case("checked account that does not exist", lambda c: c["accounts"].pop(USER), checked=[USER, A])
    case("disabled", enabled=0)
    case("disabled, two positions against one holder", lambda c: c["accounts"].update({D: account(-31000, {0: pos(30)})}), enabled=0)
    case("nobody on the other side", lambda c: [c["accounts"][u]["positions"].pop(0) for u in (A, B)])
    case("other side too small", lambda c: (c["accounts"][A]["positions"].update({0: pos(-20)}), c["accounts"][B]["positions"].update({0: pos(-79)})))
    case("other side exactly enough", lambda c: (c["accounts"][A]["positions"].update({0: pos(-20)}), c["accounts"][B]["positions"].update({0: pos(-80)})))
    case("two accounts below zero", lambda c: c["accounts"].update({D: account(-31000, {0: pos(30)})}))
    case("closing leaves the next one below zero", lambda c: (c["accounts"][B].update(cash=69000),), prices=[1100, 50, 7])
    case("equal ranks", lambda c: c["accounts"].update({A: account(10 ** 6, {0: pos(-60), 1: pos(80, table=51)}), B: account(10 ** 6, {0: pos(-60)})}))
    case("trade price above the mark", prices=[1050, 50, 7])
    case("trade price above the mark leaves a surplus", prices=[1200, 50, 7])
    case("trade price below the mark", prices=[950, 50, 7])
    case("no trade price", prices=[])
    case("negative trade price", prices=[-1, 50, 7])
    case("no mark for a position", marks=[1000], prices=[1000, 50, 7])
    case("isolated only asset ignores the allowance", isolated(-7100), reserve=10 ** 9)
    case("isolated at zero", isolated(-7000))
    case("isolated short", isolated(6900, -1000, 3000))
    case("isolated surplus", isolated(-7100), prices=[1000, 50, 8])
    case("isolated deeper loss", isolated(-7100), prices=[1000, 50, 6])
    case("isolated against several", isolated(-7100, holder=-300, more=lambda c: c["accounts"][B]["positions"].update({2: pos(-900)})), prices=[1000, 50, 8])
    case("isolated in an open asset", lambda c: c["accounts"][USER]["positions"].update({0: pos(100, -100100, 1)}), reserve=10 ** 9)
    case("isolated in an open asset, counted", lambda c: c["accounts"].update({USER: account(10 ** 6, {0: pos(100, -100100, 1)})}), reserve=100)
    case("isolated debt without size", lambda c: c["accounts"].update({USER: account(10 ** 6, {0: pos(0, -5, 1)})}))
    case("holder with isolated margin", lambda c: c["accounts"][B]["positions"][0].update(iso=1, raw=75000))
    case("cross and isolated below zero", lambda c: c["accounts"][USER]["positions"].update({2: pos(1000, -7100, 1)}) or c["accounts"][A]["positions"].update({2: pos(-3000)}))
    # Three surpluses of one account and one of another show the order in which accounts are settled.
    def surpluses(c):
        c["accounts"] = {
            USER: account(-990, {1: pos(20, table=51), 0: pos(10, -10100, 1), 2: pos(100, -705, 1)}),
            A: account(-5010, {1: pos(100, table=51)}),
            D: account(10 ** 9, {0: pos(-900), 1: pos(-900), 2: pos(-900)})}
        c["accounts"][USER]["cash"] = -1010
    case("several surpluses", surpluses, prices=[1100, 60, 8], orders={})
    case("entry notional zero", lambda c: c["accounts"][A]["positions"][0].update(entry=0))
    case("identifier at the maximum", next_id=(1 << 64) - 1)
    case("notional too large", lambda c: c.update(accounts={USER: account(-1, {1: pos(1 << 40)}), A: account(0, {1: pos(-(1 << 40))})}), marks=[0, 0, 0], prices=[0, 1 << 23, 0])
    out["dex 3"] = shifted(out["triggered"], 3)
    out["dex 3, isolated"] = shifted(out["isolated surplus"], 3)
    return out


def shifted(c, dex):
    more = {k: copy.deepcopy(c[k]) for k in ("prices", "enabled", "mode", "immediate", "checked")}
    return dict(state.shifted(c, dex), **more)


def drawn(seed):
    c = state.drawn(seed)
    r = random.Random(10 ** 6 + seed)
    holders = [u for u in c["accounts"] if u != USER]
    for asset in range(len(c["metas"])):
        # Give most positions somebody to trade with.
        asset += c["dex"] * 10000
        need = sum(row["positions"][asset]["szi"] for row in c["accounts"].values() if asset in row["positions"])
        if holders and need and r.random() < 0.9:
            p = c["accounts"][r.choice(holders)]["positions"].setdefault(asset, pos(0, lev=r.randint(1, 20), table=c["metas"][asset % 10000][0]))
            if not p["iso"]:
                p["szi"] -= need
                p["entry"] = abs(p["szi"]) * r.randint(0, 2 * c["marks"][asset % 10000])
    for user in holders:
        if r.random() < 0.7:
            c["accounts"][user]["cash"] += 10 ** 12
    if r.random() < 0.8:
        c["accounts"][USER]["cash"] -= r.choice([1, 100, 10 ** 6])
    prices = [m if r.random() < 0.6 else max(0, m + r.randint(-m // 10 - 1, m // 10 + 1)) for m in c["marks"]]
    c.update(orders={}, prices=prices, enabled=int(r.random() < 0.93), mode=r.choice([0, 1, 2]), reserve=r.choice([0, 0, 1, 10 ** 4, 10 ** 12]),
             immediate=[u for u in c["accounts"] if r.random() < 0.15], checked=[u for u in sorted(c["accounts"]) if r.random() < 0.9])
    return finish(c)


def every(count):
    cases = named()
    cases.update({"drawn %d" % seed: drawn(seed) for seed in range(count)})
    return cases


def case_line(c):
    words = [state.case_line(c), c["enabled"]] + state.listed(c["prices"], lambda v: [v])
    words += state.listed(sorted(c["immediate"]), lambda u: [u[0]]) + state.listed(sorted(c["checked"]), lambda u: [u[0]])
    return " ".join(map(str, words))


def result_line(r):
    if "panic" in r:
        return "panic " + r["panic"]
    head = ["rounds", r["rounds"], "trades"] + state.listed(r["trades"], lambda t: [
        t["asset"], t["short"], t["id"], t["buyer"][0], t["buyer_szi"], t["seller"][0], t["seller_szi"], t["px"], t["size"], t["ntl"],
        -1 if t["isolated"] is None else t["isolated"]])
    head += ["closed"] + state.listed(sorted(r["closed"].items()), lambda row: [row[0]] + state.listed(row[1], lambda u: [u[0]]))
    head += ["collected"] + state.listed(r["collected"], lambda v: [v])
    head += ["recent"] + state.listed(sorted(r["recent"].items()), list)
    head += ["checked"] + state.listed(r["checked"], lambda u: [u[0]]) + ["id", r["next_id"]]
    # The state after an error-free call, in the words of the other packet ("underwater" is its shortest head).
    tail = state.result_line(dict(error=[0x23], alerts=r["alerts"], after=r["after"]))
    return " ".join(map(str, head)) + tail.removeprefix("underwater")
