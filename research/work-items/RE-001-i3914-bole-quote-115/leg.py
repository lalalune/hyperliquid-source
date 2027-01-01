"""Compare compiled settlement and the node, including synthetic selector inputs."""
import argparse
from collections import Counter
from itertools import product
import json
from pathlib import Path

from composed import CHILD, DATA, DIRECT, ProbeCode, extract
from outflow import cases, fixture, setup
from paired import CALLEES
from requested import AMOUNTS
from settlement import Settlement
from verify import CLONE, HERE, MAX, OUT, ROW, SHA, cases as deposits, cpu, require

RECORD = HERE / "leg.json"
# Reuse only the roles for this call graph. In particular the update
# here takes a zero flag in R8 and the valuation has two overlay layers.
ROLES = {v: k for k, v in CALLEES.items()}
ROLES[0x5493080] = 0x2BBBBA0
HELPERS = {symbol: ROLES.get(addr, addr) for symbol, addr in DIRECT.items()
           if addr != 0x4DD2CA0}


class Trial(Settlement):
    def step(self, row):
        if row.va in self.real:
            self.visits.append(row.va)
        if row.va == 0x2BBF970:
            require(self.regs[cpu.R8] == 0, "update flag")
        return super().step(row)

    def trial(self, case, mode, prepare, amount, policy=None):
        self.mode, self.explicit, self.policy = mode, amount, policy
        self.visits = []
        tag, projected = self.evaluate(*case, prepare=prepare)[-2:]
        m = self.memory
        code = m.read(OUT + 8, 1) if tag == 3 else None
        state = None
        tail = None
        if tag < 2:
            # Reserve fields end at 0xab, then four bytes before the user.
            # The 20-byte address ends at 0x103. Amount begins at 0x108.
            state = (m.bytes_at(OUT, 172), m.bytes_at(OUT + 176, 84),
                     m.bytes_at(OUT + 264, 9), m.bytes_at(CLONE, 40))
            tail = m.bytes_at(OUT + 172, 4)
        return (tag, code, projected, state, self.alerts), tail


class Compiled(ProbeCode, Trial):
    copies = Settlement.copies + (160, 280, 264, 256)

    def __init__(self, image, records):
        super().__init__(image)
        self.link(image, records, HELPERS)
        setup(self)
        self.entry = CHILD


def inputs():
    for case in deposits():
        for amount in dict.fromkeys((None, case[1], 0, min(MAX, case[1] + 1))):
            for mode in (0, 1):
                yield "deposits", (case, mode, None, amount)
    for case in cases():
        for amount in AMOUNTS:
            yield "outflows", (*fixture(*case), amount)
    for case in cases():
        if case[1:3] == (0, 1):
            for utilization, level, amount in product((0, 1, 2), range(4), (None, 1, 100)):
                yield "selectors", (*fixture(*case), amount, (utilization, level))


def compare(image, records):
    target, built = setup(Trial(image)), Compiled(image, records)
    record = records["child"]
    refs = [x for x, k, _, name in record["fields"] if k == 2 and name.startswith(".rodata.")]
    require(len(refs) == 6 and len(record["table"]) == 4, "settlement dispatch")
    print("compiled bytes", len(built.raw[CHILD]), "target", 0x2BB9893 - Settlement.entry)
    print("table references", [hex(x) for x in refs], "destinations", [hex(x) for x in record["table"]])
    print("unresolved fields", len(built.unresolved))
    totals, tails, orders = Counter(), Counter(), Counter()
    for i, (group, args) in enumerate(inputs()):
        a, x = target.trial(*args)
        b, y = built.trial(*args)
        require(a == b, f"defined state mismatch at {group} {i}: {a[:3]} {b[:3]}")
        totals[group] += 1
        if x is not None:
            tails[x.hex(), y.hex()] += 1
        require(target.visits == built.visits, f"helper order mismatch at {group} {i}")
        orders[group] += len(built.visits)
    require(target.real <= target.seen and built.real <= built.seen, "incomplete helper coverage")
    print("matched field comparisons", dict(totals))
    print("matched helper visits", dict(orders))
    print("success tails at reserve +0xac (node, compiled)", sorted(tails.items()),
          "distinct pairs", len(tails))

    case = list(deposits())[3]
    for fill, value in product((0xA5, 0xC3), (0, 0x12345678)):
        def prepare(m):
            m.write(ROW + 8 + 172, 4, value)
        for m in (target, built):
            m.memory.fresh = (bytes([fill]) * cpu.STACK_SIZE, m.memory.fresh[1])
        a, x = target.trial(case, 0, prepare, None)
        b, y = built.trial(case, 0, prepare, None)
        require(a == b and x == bytes([fill]) * 4 and y == value.to_bytes(4, "little"),
                "timestamp tail provenance")
        print("fill", hex(fill), "input", hex(value), "node", x.hex(), "compiled", y.hex())

    # Withdraw with debt at 50% LTV. Level 1 refuses a computed
    # maximum, whereas level 3 uses the ordinary margin.
    sample = next(c for c in cases() if c[:5] == (3, 0, 1, 50_000_000_000_000, 100))
    args = (*fixture(*sample), None, (2, 3))
    before = built.trial(*args)[0]
    built.memory.statics[DATA + 12] = built.memory.statics[DATA + 4]
    after = built.trial(*args)[0]
    require(before[0] == 1 and after[:2] == (3, 12), "undetected dispatch corruption")
    print("replaced level 3 with 1", before[:3], after[:3])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = cpu.load_image(expected=SHA)
    require(image.exact_fde(Settlement.entry) == (Settlement.entry, 0x2BB9893), "settlement FDE")
    print("node #115", SHA)
    if args.deps:
        records = extract(args.deps, settlement=True)
        if args.write:
            RECORD.write_text(json.dumps(records, indent=2, sort_keys=True) + "\n")
        require(json.loads(RECORD.read_text()) == records, "settlement records")
    compare(image, json.loads(RECORD.read_text()))
