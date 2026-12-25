#!/usr/bin/env python3
"""RE-015 #3921: who writes `cumLedger` in node #115, and what `usdSend` adds. Static: the pinned ELF is
read and interpreted by tools/x86_115.py, never executed.

    python3 -B verify.py [--write]

- `created.tsv` is derived again (census.py), and every store of `stored.tsv` to +0x10 or +0x18 must be in it.
- `calls.tsv`: all callers of the accrual 0x2a8a8e0, with the instructions that set its arguments.
- `accrue.tsv`: 0x2a8a8e0 run from its bytes. The hash, probe and insert of the row are replaced by one row.
- `usd_send.tsv`: usdSend 0x2bfb080 with the amount and address parsers and 0x2a8a8e0 run from their bytes.
  The fee 0x2bfad60 and the balance move 0x4482740 return what the row says.
"""
import argparse
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


W = load("withdraw3", HERE.parent / "RE-011-node115-withdraw3/verify.py")
C = load("census", HERE / "census.py")
V = W.V
from x86_115 import HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, Machine, load_image  # noqa: E402

ACCRUE, USD_SEND = 0x2A8A8E0, 0x2BFB080
FALSE_STORES = {0x581A295}       # the reader index of a channel, whose object is not a row
# The writers of +0x10 and +0x18 in `created.tsv`, by layout. Those of +0x18 alone leave cumLedger as it is.
DIRECT, DIRECT_18 = {0x2A8A8E0}, {0x2A82EA0, 0x2A83960}
OTHER = {0x54A53C0, 0x54A6000, 0x54E2920, 0x54E3030, 0x54E3740, 0x54E3F00, 0x54E5AA0, 0x54E5C20, 0x54E5F90,
         0x54E6250, 0x54ECE10, 0x54ED5F0, 0x54EE070, 0x54EE690, 0x54EEEA0, 0x54EF0B0, 0x54EF2C0, 0x54EF7B0,
         0x54EFCA0, 0x54F1270, 0x5594110, 0x5594F60, 0x55988F0, 0x559AC10, 0x559D4C0, 0x559E900}
OTHER_18 = {0x54DF920, 0x54E03E0, 0x54E0EC0, 0x54E1040}
SENDER, TO = V.address(0x42), bytes([0x11] * 20)
MAX, MIN = (1 << 63) - 1, -(1 << 63)


def check(ok, what):
    if not ok:
        raise SystemExit("failed: " + what)


def created(index):
    rows, writers = [], {"map+0x10": set(), "map+0x18": set()}
    addresses = set()
    for function, call, stores in C.created(index):
        cells = []
        for offset, ats in sorted(stores.items(), key=str):
            cells += ["%s:%#x" % (offset, at) for at in sorted(ats)]
            if offset in writers:
                writers[offset] |= {C.F.func(at)[0] for at in ats}
                addresses |= set(ats)
        rows.append("%#x\t%#x\t%s" % (function, call, " ".join(cells) or "-"))
    return rows, writers, addresses


def calls(index):
    """For each call of 0x2a8a8e0, the last writes of RDX, ECX and R8 before it without a branch between."""
    names = {"rdx": "rdx", "edx": "rdx", "rcx": "rcx", "ecx": "rcx", "r8": "r8", "r8d": "r8"}
    for function, call in C.callers(index, ACCRUE):
        code = C.F.code(function, C.F.ENDS[function])
        found = {}
        for at in sorted((a for a in code if a < call), reverse=True):
            ins = code[at]
            if ins.mnemonic[0] == "j" or ins.mnemonic == "call":
                break
            first = ins.op_str.split(",")[0]
            if first in names and ins.mnemonic not in ("cmp", "test"):
                found.setdefault(names[first], "%s %s" % (ins.mnemonic, ins.op_str))
        yield "%#x\t%#x\t%s" % (function, call, "\t".join(found.get(r, "-") for r in ("rdx", "rcx", "r8")))


def with_row(exchange, users):
    """The user rows, one per address, found through the insert that 0x2a8a8e0 and 0x2a8cbc0 share."""
    mem, rows = exchange.mem, {}

    def insert(m):
        # The entry is vacant (word 0 is the table), with the key behind the hash.
        key = mem.bytes_at(m.regs[RDI] + 0x18, 20)
        m.regs[RAX] = rows.setdefault(key, exchange.alloc_row())

    exchange.m.calls.update({0x2B6E540: lambda m: m.regs.__setitem__(RAX, 1),
                             0x26FE6D0: lambda m: m.regs.__setitem__(RAX, 0), 0x26F6BD0: insert})
    for name in (0x2A8CBC0, ACCRUE):
        exchange.m.calls.pop(name, None)
    for key, (ten, eighteen) in users.items():
        rows[key] = exchange.alloc_row()
        mem.put_bytes(rows[key] + 0x10, struct.pack("<qq", ten, eighteen))
    return rows


class Exchange(W.Exchange):
    rows_at = HEAP_BASE + 0x9000

    def alloc_row(self):
        self.rows_at += 0x60
        self.mem.put_bytes(self.rows_at, bytes(0x60))
        return self.rows_at

    def counters(self, rows, key):
        return struct.unpack("<qq", self.mem.bytes_at(rows[key] + 0x10, 16)) if key in rows else None


def bits(value):
    return value & ((1 << 64) - 1)


def run_accrue(image, relative, before, delta, flag, alt, patches=None):
    x = Exchange(image, relative, dict(W.DEFAULT), patches)
    rows = with_row(x, {SENDER: before})
    x.m.real = V.AllBut(x.m.calls)
    x.m.run(ACCRUE, {RDI: W.EXCHANGE, RSI: W.USER, RDX: bits(delta), RCX: flag, R8: bits(alt)})
    return x.counters(rows, SENDER), len([e for e in x.log if e == ("report",)])


ACCRUALS = [((0, 0), d, 0, 5) for d in (0, 1, 9_999, 10_000, 19_999, -1, -9_999, -10_000, -19_999, 123_456_789, MAX, MIN)]
ACCRUALS += [((7, -7), d, 1, alt) for d, alt in ((0, 25_000), (50_000, 0), (-10_000, 10_000), (0, -1))]
ACCRUALS += [((MAX, 0), 10_000, 0, 0), ((MIN, 0), -10_000, 0, 0), ((0, MAX), 0, 1, 10_000), ((MAX, MAX), 9_999, 0, 0),
             ((MAX - 1, MIN + 1), 20_000, 0, 0), ((MAX - 1, MIN), 20_000, 1, -20_000)]


def accrue_rows(image, relative):
    yield "ten\teighteen\tdelta\tflag\talt\tten_after\teighteen_after\toverflow_reports"
    for before, delta, flag, alt in ACCRUALS:
        after, reports = run_accrue(image, relative, before, delta, flag, alt)
        yield "\t".join(map(str, (*before, delta, flag, alt, *after, reports)))


def run_send(image, relative, amount, to, fee, known, patches=None):
    x = Exchange(image, relative, {**W.DEFAULT, "last": 0}, patches)
    mem, moved = x.mem, []
    rows = with_row(x, {SENDER: (0, 0)})

    def move(m):
        moved.append((m.regs[R8], m.regs[R9]))
        mem.put_bytes(m.regs[RDI], struct.pack("<H", V.OK_WORD))

    def fees(m):
        m.regs[RAX], m.regs[RDX] = fee, 0 if known else 1

    x.m.calls.update({0x2BFAD60: fees, 0x4482740: move, 0x2C01570: lambda m: None,
                      EVENT: lambda m: None})
    x.m.slots.update(x.m.calls)
    x.m.real = V.AllBut(x.m.calls)
    texts = (to, amount)
    for i, text in enumerate(texts):
        mem.put_bytes(W.TEXT + 0x200 * i, text.encode() + b"\0")
        mem.put_bytes(W.ACTION + 0x18 * i, struct.pack("<QQQ", 0, W.TEXT + 0x200 * i, len(text)))
    x.m.run(USD_SEND, {RDI: W.OUT, RSI: W.EXCHANGE, RDX: W.USER, RCX: W.ACTION, R8: W.ACTION + 0x18, R9: 12})
    status = mem.read(W.OUT, 2)
    return status, moved, x.counters(rows, SENDER), x.counters(rows, bytes.fromhex(to[2:]))


EVENT = 0x3FBB2A0                # the ledger event, which does not touch the rows
SENDS = [(amount, fee, known) for amount in ("1", "0.019999", "0.01", "0.009999", "12.345678", "1000000")
         for fee, known in ((0, True), (0, False))]
SENDS += [("1.5", 1_000_000, False), ("1.009999", 1_000_000, False), ("2.019999", 1_000_000, True), ("0", 0, True)]


def send_rows(image, relative):
    yield "amount\tfee\tstatus\tunits\tsender_ten\tsender_eighteen\tto_ten\tto_eighteen"
    for amount, fee, known in SENDS:
        status, moved, sender, to = run_send(image, relative, amount, "0x" + TO.hex(), fee, known)
        units = moved[0][0] if moved else 0
        check(not moved or moved == [(units, fee)], "arguments of 0x4482740")
        yield "\t".join(map(str, (amount, fee, hex(status), units, *sender, *(to or ("-", "-")))))


# (address, bytes, patched bytes, what must change)
CONTROLS = (
    (0x2A8A9B9, "48c1fa0b", "48c1fa0a", "accrue"),
    (0x2A8A9D1, "4c0f45742418", "4c0f44742418", "accrue"),
    (0x2BFB748, "48f7da", "909090", "send"),
    (0x2BFB765, "482b542430", "9090909090", "send"),
)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = load_image()
    relative = image.relative()

    def compare(name, rows):
        body = "\n".join(rows) + "\n"
        if write:
            (HERE / name).write_text(body)
        check((HERE / name).read_text() == body, name + " differs from the target")
        return len(rows)

    index = C.call_index()
    rows, writers, addresses = created(index)
    compare("created.tsv", rows)
    check(writers["map+0x10"] == DIRECT | OTHER, "writers of +0x10")
    check(writers["map+0x18"] - writers["map+0x10"] == DIRECT_18 | OTHER_18, "writers of +0x18 alone")
    stored = [line.split("\t") for line in (HERE / "stored.tsv").read_text().splitlines()]
    found = {int(hit.split(":")[1], 16) for row in stored for hit in row[2].split() if hit != "-"}
    check(found - addresses == FALSE_STORES, "a store to an existing row that no insert reaches")
    check([int(r[0], 16) for r in stored] == sorted({s[1] for s in C.F.sites()[0]}), "address sites")
    sites = compare("calls.tsv", list(calls(index)))
    accruals = compare("accrue.tsv", list(accrue_rows(image, relative))) - 1
    sends = compare("usd_send.tsv", list(send_rows(image, relative))) - 1

    for at, old, new, kind in CONTROLS:
        offset, old, new = image.offset(at), bytes.fromhex(old), bytes.fromhex(new)
        check(image.blob[offset:offset + len(old)] == old, "bytes at %#x" % at)
        patches = {at + i: byte for i, byte in enumerate(new)}
        if kind == "accrue":
            case = ((7, -7), 50_000, 1, 0)
            pair = [run_accrue(image, relative, *case, p) for p in (None, patches)]
        else:
            pair = [run_send(image, relative, "1.5", "0x" + TO.hex(), 1_000_000, False, p) for p in (None, patches)]
        check(pair[0] != pair[1], "control at %#x" % at)
    budget = sum(row[1] == "budget" for row in stored)
    print("%d insert calls, %d writers of +0x10, %d of +0x18 alone; %d address sites (%d stopped at the step limit); "
          "%d accrual calls; %d accruals and %d sends interpreted; %d controls" % (
              len(rows), len(writers["map+0x10"]), len(DIRECT_18 | OTHER_18), len(stored), budget, sites, accruals,
              sends, len(CONTROLS)))


if __name__ == "__main__":
    main()
