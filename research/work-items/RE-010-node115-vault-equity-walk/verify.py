#!/usr/bin/env python3
"""RE-010: interpret node #115's Vault::vault_equity child walk for the Rust aggregate.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets the authenticated FDE 0x44aad40..0x44ab017.
The amount lookup 0x44a9430 and the overflow report at slot 0x64e4ea8 are hooks.

    python3 research/work-items/RE-010-node115-vault-equity-walk/verify.py           # re-derive and compare
    python3 research/work-items/RE-010-node115-vault-equity-walk/verify.py --write   # regenerate the rows
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

ROWS = ROOT / "src/vaults/tests/equity_walk_115.tsv"
RESULT = PACKET / "verification.json"
HEADER = "mode\tparent\tkeys\tamounts\ttotal\toverflows"
EQUITY, END = 0x44AAD40, 0x44AB017
AMOUNT, REPORT_SLOT, REPORT = 0x44A9430, 0x64E4EA8, 0x4524E40
VAULT, CONTEXT, NODES = x.HEAP_BASE + 0x100, x.HEAP_BASE + 0x400, x.HEAP_BASE + 0x1000
USED = 0x80000
MAX, MIN = (1 << 63) - 1, -(1 << 63)
PARENT = 5000


def address(number):
    return number.to_bytes(20, "big")


class Rig(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory.statics[REPORT_SLOT] = REPORT
        self.calls = {AMOUNT: self.amount}
        self.slots = {REPORT: self.report}

    def amount(self, m):
        if m.regs[x.RDI] != CONTEXT or len(self.lookups) == len(self.amounts):
            raise x.Halt("unexpected amount lookup")
        m.regs[x.RAX] = self.amounts[len(self.lookups)] & x.MASK[8]
        self.lookups.append(int.from_bytes(m.memory.bytes_at(m.regs[x.RSI], 20), "big"))

    def report(self, m):
        self.overflows += 1

    def node(self, shape, keys):
        """Lay out one std B-tree node: parent 0x0, keys 0x8, index 0xe4, length 0xe6, edges 0xe8."""
        at, self.arena = self.arena, self.arena + 0x150
        memory, count = self.memory, 0
        memory.write(at, 8, 0)
        for slot, part in enumerate(shape):
            if isinstance(part, tuple):
                child = self.node(part, keys)
                edge = slot // 2
                memory.write(child, 8, at)
                memory.write(child + 0xE4, 2, edge)
                memory.write(at + 0xE8 + 8 * edge, 8, child)
            else:
                memory.put_bytes(at + 8 + 20 * count, address(next(keys)))
                count += 1
        memory.write(at + 0xE6, 2, count)
        return at

    def equity(self, mode, parent, shape, height, keys, amounts):
        memory = self.memory
        memory.reset(USED)
        self.arena, self.lookups, self.overflows, self.amounts = NODES, [], 0, amounts
        memory.write(VAULT, 4, mode)
        memory.write(VAULT + 8, 8, self.node(shape, iter(keys)) if keys else 0)
        memory.write(VAULT + 0x10, 8, height)
        memory.write(VAULT + 0x18, 8, len(keys))
        memory.put_bytes(VAULT + 0x8C, address(parent))
        if self.arena > x.HEAP_BASE + USED:
            raise x.Halt("node arena exhausted")
        total = self.run(EQUITY, {x.RDI: VAULT, x.RSI: CONTEXT})
        return (total ^ 1 << 63) - (1 << 63), self.overflows, self.lookups


def leaf(count):
    return ("k",) * count


def tree(height, fanout):
    """Every node at each inner level has `fanout` edges separated by single keys."""
    shape = leaf(fanout - 1)
    for _ in range(height):
        shape = (shape,) + ("k", shape) * (fanout - 1)
    return shape


def size(shape):
    return sum(size(part) if isinstance(part, tuple) else 1 for part in shape)


def cases():
    def spread(count):
        return [(700 + 13 * i) * (-1 if i % 4 == 3 else 1) for i in range(count + 1)]

    for mode in (0, 1, 2, 3, 0x102, 0xFFFFFFFF):
        yield mode, PARENT, leaf(2), 0, (1, 2), [600, 400, 30]
    for count in range(12):
        yield 2, PARENT, leaf(count), 0, tuple(range(1, count + 1)), spread(count)
    for height, fanout in [(1, 2), (1, 6), (1, 12), (2, 3), *((height, 2) for height in range(2, 10))]:
        shape = tree(height, fanout)
        yield 2, PARENT, shape, height, tuple(range(1, size(shape) + 1)), spread(size(shape))
    for keys in ((1,), (1, 2), (1, 2, 3)):  # the parent address is itself a stored key
        for parent in keys:
            yield 2, parent, leaf(len(keys)), 0, keys, [600] + [600 if key == parent else 400 for key in keys]
    yield 2, PARENT, leaf(2), 0, (2, 2), [600, 400, 400]  # malformed: a set cannot hold this
    yield 2, 1, leaf(3), 0, (1, 2, 2), [600, 600, 400, 400]  # malformed, with the parent stored too
    for amounts in ([MAX, 1], [MAX, 1, -5], [MAX - 1, 1, 1], [MIN, -1], [MIN, -1, 7], [MIN + 1, -1, -1],
                    [MAX, 1, 1, MIN], [MIN, -1, MAX, 5], [MAX, MIN, MIN], [0, MAX, MAX, MIN, MIN]):
        count = len(amounts) - 1
        yield 2, PARENT, leaf(count), 0, tuple(range(1, count + 1)), amounts


def rows(rig):
    for mode, parent, shape, height, keys, amounts in cases():
        total, overflows, lookups = rig.equity(mode, parent, shape, height, keys, amounts)
        if lookups != [parent, *(keys if mode == 2 else ())]:
            raise x.EvidenceError("lookups are not the vault followed by every stored key: %s" % lookups[:8])
        yield "\t".join((str(mode), str(parent), ",".join(map(str, keys)) or "-",
                         ",".join(map(str, amounts)), str(total), str(overflows)))


CONTROLS = (  # (address, original, replacement)
    (0x44AAD69, 0x02, 0x03),  # relationship tag that has children
    (0x44AAD54 + 3, 0x8C, 0x8D),  # vault address field
    (0x44AAF4B + 3, 0x18, 0x14),  # last four bytes of a stored key
    (0x44AAF53 + 4, 0x08, 0x1C),  # first sixteen bytes of a stored key
    (0x44AAF40 + 3, 0x01, 0x02),  # next slot in a leaf
    (0x44AAFB0 + 3, 0x3F, 0x3E),  # saturation sign
    (0x44AAF6D, 0x70, 0x71),  # overflow branch
)


def control(image, address_, original, replacement, baseline):
    if image.blob[image.offset(address_)] != original:
        raise x.EvidenceError("control byte moved: %#x" % address_)
    changed, stopped = 0, False
    try:
        for want, got in zip(baseline, rows(Rig(image, {address_: replacement}))):
            changed += want != got
    except (x.Halt, x.EvidenceError):
        stopped = True
    if not changed and not stopped:
        raise x.EvidenceError("control %#x has no effect" % address_)
    return {"va": hex(address_), "from": original, "to": replacement, "rows_changed": changed, "stopped": stopped}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    if image.exact_fde(EQUITY) != (EQUITY, END) or image.relative().get(REPORT_SLOT) != REPORT:
        raise x.EvidenceError("FDE or slot moved")
    rig = Rig(image)
    lines = list(rows(rig))
    controls = [control(image, *row, lines) for row in CONTROLS]
    body = [row.va for row in x.decode_range(image, EQUITY, END)]
    missed = [hex(va) for va in body if va not in rig.seen]
    offset = image.offset(EQUITY)
    table = HEADER + "\n" + "\n".join(lines) + "\n"
    result = {"target_sha256": x.SHA256, "start": hex(EQUITY), "end": hex(END),
              "body_sha256": hashlib.sha256(image.blob[offset:offset + END - EQUITY]).hexdigest(),
              "instructions": len(body), "executed": len(body) - len(missed), "not_executed": missed,
              "controls": controls, "rows": {"path": str(ROWS.relative_to(ROOT)), "count": len(lines),
                                             "sha256": hashlib.sha256(table.encode()).hexdigest()}}
    text = json.dumps(result, indent=1, sort_keys=True) + "\n"
    if write:
        ROWS.write_text(table)
        RESULT.write_text(text)
    elif ROWS.read_text() != table or RESULT.read_text() != text:
        raise x.EvidenceError("stored rows or result differ")
    print("%s: %d rows" % (ROWS.relative_to(ROOT), len(lines)))
    print("%#x: %d/%d instructions interpreted" % (EQUITY, len(body) - len(missed), len(body)))
    print("controls: %d" % len(controls))


if __name__ == "__main__":
    main()
