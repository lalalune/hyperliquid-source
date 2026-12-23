#!/usr/bin/env python3
"""RE-006 #3915. Interpret #115 bytes offline. Run at the repository root."""
import collections
import hashlib
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-006-i3915-perp-match-emulation-115")
import emulate as em

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class Trace(em.PerpMatchWorld):
    """Observe the two calls via slot 0x64e5a70 without replacing the helper."""

    def step(self, row):
        if row.va in (0x5902EDC, 0x5903CFB):
            self.pending = (self.regs[em.x.RCX] & 255, self.regs[em.x.R8])
        if row.va in (0x5902EE2, 0x5903D01):
            self.checks.append((*self.pending, self.regs[em.x.RAX] & 255))
            self.sites.append("cross" if row.va == 0x5902EE2 else "rest")
        return super().step(row)


def scenarios():
    for side, inside, edge in [(0, 51999, 52000), (1, 48001, 48000)]:
        def maker(user, price=50000):
            return (user, 1 - side, price, 500, 2)

        def take(price=edge, lots=1000, tif=2):
            return ("E", side, price, lots, tif)

        a, b, adverse, own = maker("A"), maker("B"), maker("C", edge), maker("E")
        cases = {
            "rest_in": [take(inside)],
            "rest_out": [take()],
            "first": [adverse, take()],
            "fifo": [a, b, adverse, take(lots=1500)],
            "full": [a, adverse, take(lots=500)],
            "partial": [a, adverse, take(lots=300)],
            "later": [a, adverse, take()],
            "later_ioc": [a, adverse, take(tif=1)],
            "self_later": [own, adverse, take()],
            "self_rest": [own, take()],
            "self_fill_later": [own, a, adverse, take()],
            "rest_after_fill": [a, take()],
            "rest_same": [a, take(50000)],
            "noncross": [adverse, take(inside)],
            "alo": [a, take(tif=0)],
            "ioc": [take(tif=1)],
            "ioc_after_fill": [a, take(tif=1)],
        }
        for name, orders in cases.items():
            yield ("ask_" if side else "bid_") + name, orders


def joined(items):
    return ",".join(":".join(map(str, item)) for item in items) or "-"


def project(row):
    book, response, orders = row["book"], row["reply"], row["input"]
    reply = ("ok:{}:{}".format(response["oid"], int(response["resting"]))
             if response["kind"] == "ok" else "err:{}".format(response["code"]))
    fills = joined((f["maker_oid"], f["px"], f["sz"]) for f in row["fills"])
    cancelled = joined((s["oid"], s["status_code"]) for s in row["statuses"]
                       if s["status_code"] != 1)
    live = joined((o["oid"], o["user"], level["side"], level["px"], o["sz"], o["orig_sz"])
                  for level in book["levels"] for o in level["orders"])
    positions = joined(sorted(row["positions"].items()))
    return "\t".join(map(str, (row["case"], row["oid"], *orders, joined(row["checks"]),
                               reply, fills, cancelled, book["last_trade_px"],
                               book["total_sz"], live, positions)))


def replay(image, name, orders, patches=None):
    world = Trace(image, patches=patches)
    world.build("ABCE")
    rows = []
    for order in orders:
        oid = world.q(world.S + 0x38)
        world.checks, world.sites = [], []
        row = world.call_insert_0x5901dd0(*order)
        rows.append(dict(case=name, oid=oid, input=order, checks=world.checks,
                         sites=world.sites, **row))
    return rows, world


def main():
    image = em.x.load_image()
    digest = hashlib.sha256(image.blob).hexdigest()
    em.require(digest == TARGET, "wrong node #115 digest")
    print(f"node115={digest}")
    rows, cases, sites, stubs, entries = [], {}, collections.Counter(), collections.Counter(), set()
    steps = 0
    for name, orders in scenarios():
        case, world = replay(image, name, orders)
        cases[name] = (orders, case[-1], world.seen)
        rows.extend(case)
        steps += world.steps
        for row in case:
            sites.update(row["sites"])
        stubs.update(world.stubbed)
        entries.update(world.real.hit | world.hit_entries)
        del world
    em.require({em.VA_INSERT_ORDER, em.VA_MATCH_STEP, em.VA_PRICE_BAND} <= entries,
               "missing target call")
    em.require(not stubs["overflow_log"], "unexpected overflow log")
    print(f"cases={len(cases)} insertions={len(rows)} steps={steps} fdes={len(entries)}")
    print(f"checks={dict(sites)} stubs={dict(sorted(stubs.items()))}")
    columns = "case oid user side px lots tif checks reply fills cancellations last total live positions"
    tsv = columns.replace(" ", "\t") + "\n" + "".join(project(row) + "\n" for row in rows)
    for filename, content in (("raw.jsonl", em.format_jsonl(rows)), ("vectors.tsv", tsv)):
        path = HERE / filename
        if "--write" in sys.argv:
            path.write_bytes(content.encode())
        em.require(path.read_bytes() == content.encode(), f"drift in {filename}")
        print(f"{filename} sha256={hashlib.sha256(content.encode()).hexdigest()}")
    # Invert JE in the interpreter's instruction view only. Check changes to
    # final decisions or orders, not the instrumented branch trace.
    for name, va in (("bid_rest_out", 0x5903D03), ("ask_self_later", 0x5902EE4),
                     ("ask_first", 0x5902EE4),
                     ("bid_later", 0x5903883), ("ask_rest_after_fill", 0x5904226)):
        orders, expected, seen = cases[name]
        off = image.offset(va)
        em.require(va in seen and image.blob[off:off + 2] == b"\x0f\x84", "bad JE site")
        changed, _ = replay(image, name, orders, {va + 1: 0x85})
        fields = [k for k in ("reply", "book", "fills", "statuses")
                  if expected[k] != changed[-1][k]]
        if name == "ask_self_later":
            # This mutant rejects on the first level instead of the second.
            # It has exactly the same externally visible result.
            em.require(not fields and expected["checks"] != changed[-1]["checks"],
                       "expected a trace-only difference")
            print(f"mutant={name} je={va:#x} trace-only, no output difference")
            continue
        em.require(bool(fields), f"unobserved mutation {name} at {va:#x}")
        print(f"mutant={name} je={va:#x} differs={','.join(fields)}")



if __name__ == "__main__":
    main()
