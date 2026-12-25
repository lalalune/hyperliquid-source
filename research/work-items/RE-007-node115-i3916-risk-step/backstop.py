"""The backstop liquidation of a named DEX in the risk step: 0x2bf6d66..0x2bf73e0 of 0x2bf2ed0 (see README.md)."""
import random

import risk
import risk_cases
from adl_cases import state
from risk import CH, TREE, Done, Risk, Trap, trading, x

PROLOGUE_END, BEGIN = 0x2BF2F4B, 0x2BF6D66
# After the last row; no backstop (main DEX, or mode 2); mode 1, which only sells the DEX account's positions.
ENDS = {0x2BF73E0: "backstop", 0x2BF78F0: "none", 0x2BF75D3: "sells only"}
RETURNED = 0x2BF727B
TAKEOVER = trading.ENTRY


def dex_address(dex):
    return b"\x40" + bytes(11) + dex.to_bytes(8, "big")


class Backstop(Risk):
    """The function's own prologue, then this part, with the scan 0x4479a20 and the takeover 0x2c300a0 interpreted."""

    fill = trading.Step.fill

    def step(self, row):
        if row.va == PROLOGUE_END:
            # What the skipped part leaves: the DEX, the exchange and the accounts of the market liquidations.
            self.regs[x.R12], self.regs[x.RBP] = self.dex, self.ex
            self.tree_set(self.regs[x.RSP] + 0x130, sorted(self.candidates))
            self.last = row.va
            return BEGIN
        if row.va in ENDS:
            self.ended = ENDS[row.va]
            raise Done
        if row.va == TAKEOVER:
            r = self.regs
            assert (r[x.RSI], r[x.RCX]) == (self.ex, self.dex) and r[x.R8] in (0, 1), "takeover arguments"
            plan, address = self.word(r[x.RSP] + 8), dex_address(self.dex)
            assert self.word(plan + 16) == 1 and self.memory.bytes_at(self.word(plan + 8), 20) == address, "one liquidator"
            assert self.word(plan + 0x30) == 0 and self.memory.bytes_at(plan + 0x38, 20) == address, "no routes, same fallback"
            self.log.append(("takeover", self.memory.bytes_at(r[x.RDX], 20), r[x.R9] if r[x.R8] else None))
        if row.va == RETURNED:
            self.log.append(("status", self.memory.read(self.regs[x.RSP] + 0x5C0, 2)))
        return super().step(row)

    def probe(self, c):
        self.build(c)
        self.words(CH + 0x148, *self.fresh)
        self.words(CH + 0x378, TREE if c["dex"] == 0 else 0, 0, 8, 0, 0)
        m = self.memory
        m.write(self.far + 0x3850, 1, c["mode_byte"])
        self.words(risk.adl.WORKER, 0, 0, risk.adl.WORKER + 0x20)
        self.words(risk.adl.WORKER + 0x20 + 0x208, 0)
        self.candidates, self.ended, self.seen = c["candidates"], None, set()
        args = {x.RDI: risk.OUT, x.RSI: self.ex, x.RDX: self.dex, x.RCX: risk.INPUT, x.R8: 0}
        try:
            self.run(self.entry, args)
        except Trap as trap:
            return dict(panic=str(trap))
        except Done:
            pass
        # The numbers of the takeovers are kept in the exchange here.
        return dict(ended=self.ended, log=self.log, next_trade=self.word(self.ex + 0x38), alerts=self.alerts,
                    after=dict(self.after(), next_id=self.word(self.ex + 0x40)))


def named_dex(c, seed, dex=3):
    """A takeover case on a named DEX whose own account is one of the case's others."""
    r = random.Random(4 * 10 ** 6 + seed)
    c = c if c["dex"] else state.shifted(c, dex)
    own = dex_address(c["dex"])
    old = r.choice([u for u in c["accounts"] if u != c["user"]] or [None])
    rename = lambda u: own if u == old else u  # noqa: E731
    c = dict(c, accounts={rename(u): v for u, v in c["accounts"].items()}, orders={rename(u): v for u, v in c["orders"].items()},
             touched=sorted(map(rename, c["touched"])), active=sorted(map(rename, c["active"])))
    if old and r.random() < 0.7:
        c["accounts"][own] = dict(c["accounts"][own], cash=min(c["accounts"][own]["cash"] + 10 ** 12, (1 << 63) - 1))
    candidates = [u for u in sorted(c["accounts"]) if r.random() < 0.85]
    c = risk_cases.step(dict(c, prices=c["marks"], enabled=1, immediate=[], checked=[]), next_trade=r.randint(0, 10 ** 6),
                        contexts=r.random() < 0.8, decimals=[r.randint(0, 5) for _ in c["metas"]])
    return dict(c, candidates=candidates, mode_byte=0)


def every(count):
    out = {}
    for name, c in state.named().items():
        out[name] = named_dex(c, len(out))
    out.update({"drawn %d" % seed: named_dex(state.drawn(seed), seed) for seed in range(count)})
    first = next(c for name, c in out.items() if name.startswith("drawn"))
    main = risk_cases.step(risk_cases.joined.adl_cases.named()["triggered"])
    for mode in (0, 1, 2):
        out["mode %d" % mode] = dict(first, mode_byte=mode)
        out["main DEX, mode %d" % mode] = dict(main, candidates=sorted(main["accounts"]), mode_byte=mode)
    return out


def case_line(c):
    return " ".join(map(str, [state.case_line(c), c["next_trade"], c["mode_byte"], len(c["candidates"])] + [u[0] for u in c["candidates"]]))


def result_line(c, r):
    if "panic" in r:
        return "panic " + r["panic"]
    words, log = [r["ended"].replace(" ", "-"), sum(row[0] == "takeover" for row in r["log"])], r["log"]
    for i, row in enumerate(log):
        kind = row[0]
        if kind == "takeover":
            words += ["takeover", row[1][0], -1 if row[2] is None else row[2]]
        elif kind == "status":
            words += ["status", row[1]]
        elif kind == "cancel":
            words += ["cancel", row[1], row[2][0]]
        elif kind == "fill":
            _, number, buyer, held, seller, sold, px, asset, size, ntl, short, _flags = row
            words += ["fill", number, buyer[0], held, seller[0], sold, px, asset, size, ntl, short]
        elif kind == "ledger":
            words += ["ledger", row[1][0], row[2], row[3], row[4]]
    return " ".join(map(str, words + ["next-trade", r["next_trade"], state.result_line(dict(events=[], alerts=r["alerts"], after=r["after"]))]))
