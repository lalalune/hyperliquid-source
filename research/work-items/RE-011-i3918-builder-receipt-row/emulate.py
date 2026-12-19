#!/usr/bin/env python3
"""RE-011 #3918: run the per-transaction receipt-row slice of the three node #115 HyperEVM block builders in the
offline x86-64 interpreter.

The binary is never executed: tools/x86_115.py interprets its instruction bytes. Each builder's slice runs from
just after the execution result has been copied into the frame to the log-scan gate (the scan itself is
RE-011-i3918-builder-log-scan):

    0x29a6b90  0x29a812c..0x29a84a9
    0x5601e50  0x56034b8..0x560384c
    0x5605ee0  0x56074c4..0x5607857

Real code: the slices and everything they reach (per-address gas map entry 0x2db27d0 / 0x4dcb460, its value
accessor 0x24221d0 / 0x4da4a90, the logs collect 0x22ce230 / 0x5ad50f0, the receipt clone 0x23217f0 /
0x5b45760, the 0x28-byte Vec grow behind GOT 0x64e6e40 and whatever they call). Stubbed: jemalloc allocate /
reallocate / free, libc memcpy/memmove/memset/memcmp, and the Bytes vtable drop (+0x20).

A block is a list of transactions (result variant, ResultGas words, logs, 20-byte address, tx type). The
harness writes the frame slots the slice reads, runs it, and reads back the receipt rows, the running
cumulative gas, and the value stored into the per-address map at each transaction.

    python3 -B emulate.py            # interpret every case and compare with cases.tsv
    python3 -B emulate.py --write    # regenerate cases.tsv
"""
import argparse
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402
from x86_115 import (RAX, RCX, RDI, RDX, RSI, RSP, RBP, R14, R15, HEAP_BASE, STACK_TOP, Halt,  # noqa: E402
                     Machine, load_image)

NICHE = 0x8000000000000000
MAX = 0xFFFFFFFFFFFFFFFF
RSP0 = STACK_TOP - 0x2000

# Per builder: slice entry and join, frame offsets (from rsp) the slice reads, registers live on entry, and the
# pc of the store into the per-address map value. Observed in the disassembly cited in README.md.
BUILDERS = {
    0x29A6B90: dict(start=0x29A812C, end=0x29A84A9, result=0x200, cum=0x50, addr=0xD0, map=0x180, txtype=0x9E0,
                    rows=0x70, regs={RBP: NICHE}, store=0x29A8201),
    0x5601E50: dict(start=0x56034B8, end=0x560384C, result=0xC80, cum=0x8, addr=0x70, map=0xC0, txtype=0x900,
                    rows=0xE0, regs={R14: RSP0 + 0xFF0, R15: RSP0 + 0x370}, store=0x560358D),
    0x5605EE0: dict(start=0x56074C4, end=0x5607857, result=0xC60, cum=0x8, addr=0x80, map=0xD0, txtype=0x8E0,
                    rows=0xF0, regs={R14: RSP0 + 0x360}, store=0x560759B),
}
IMPORTS = {0x64DF508: "memcpy", 0x64DF750: "memset", 0x64DFB50: "memcmp", 0x64DF568: "memmove"}
MARK = 0x7700000000
BYTES_VT = 0x6403FC0          # the Bytes vtable RE-011-i3918-builder-log-scan uses for log data
LOG, ROW = 0x50, 0x28
SUCCESS, REVERT, HALT = "success", "revert", "halt"

ARENA = HEAP_BASE + 0x1000


def u64(v):
    return struct.pack("<Q", v & MAX)


class Run(Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.events = []
        self.next_alloc = ARENA
        self.sizes = {}
        relative = image.relative()
        self.memory.statics.update(relative)
        bss = image.named[".bss"]
        low, high = bss["address"], bss["address"] + bss["size"]
        plain = self.memory.bytes_at

        def bytes_at(addr, count):
            if low <= addr < high and addr not in self.memory.statics:
                return bytes(count)
            return plain(addr, count)
        self.memory.bytes_at = bytes_at
        for i, slot in enumerate(IMPORTS):
            self.memory.statics[slot] = MARK + 0x10 * i
        mem, ev = self.memory, self.events

        def alloc(m):
            size = m.regs[RDI]
            m.regs[RAX] = self.bump(size)
            self.sizes[m.regs[RAX]] = size

        def realloc(m):
            old, size = m.regs[RDI], m.regs[RSI]
            new = self.bump(size)
            mem.copy(new, old, min(size, self.sizes.get(old, 0)))
            self.sizes[new] = size
            m.regs[RAX] = new

        def dealloc(m):
            ev.append("free")

        def memcpy(m):
            mem.copy(m.regs[RDI], m.regs[RSI], m.regs[RDX])
            m.regs[RAX] = m.regs[RDI]

        def memset(m):
            mem.put_bytes(m.regs[RDI], bytes([m.regs[RSI] & 0xFF]) * m.regs[RDX])
            m.regs[RAX] = m.regs[RDI]

        def memcmp(m):
            a = mem.bytes_at(m.regs[RDI], m.regs[RDX])
            b = mem.bytes_at(m.regs[RSI], m.regs[RDX])
            m.regs[RAX] = 0 if a == b else (1 if a > b else 0xFFFFFFFF)

        def bytes_drop(m):
            ev.append("drop:%d" % m.regs[RDX])

        hooks = {relative[0x64DF480]: alloc, relative[0x64DF4A0]: dealloc, 0x635A7A0: realloc,
                 relative[BYTES_VT + 0x20]: bytes_drop}
        for i, name in enumerate(IMPORTS.values()):
            hooks[MARK + 0x10 * i] = {"memcpy": memcpy, "memset": memset, "memcmp": memcmp, "memmove": memcpy}[name]
        self.slots = hooks
        self.calls = {0x635A7A0: realloc}
        text = image.named[".text"]
        starts = frozenset(s for s in image.starts if text["address"] <= s < text["address"] + text["size"])
        self.real = starts - set(hooks) - set(self.calls)
        self.step_limit = 2_000_000

    def bump(self, size, align=16):
        at = (self.next_alloc + align - 1) & ~(align - 1)
        self.next_alloc = at + max(size, 1)
        self.sizes[at] = size
        if self.next_alloc >= HEAP_BASE + X.HEAP_SIZE:
            raise Halt("arena exhausted")
        return at

    def slice(self, start, end, regs, store):
        self.regs = [0x1111111111111100 + r for r in range(16)]
        self.regs[RSP] = RSP0
        for reg, value in regs.items():
            self.regs[reg] = value
        pc, limit, stored = start, self.step_limit, []
        while pc != end:
            limit -= 1
            if limit < 0:
                raise Halt("step limit")
            row = self.cache.get(pc)
            if row is None:
                row = X.decode(self.read_code, pc)
                self.cache[pc] = row
            if pc == store:
                stored.append(self.regs[RCX])
            self.steps += 1
            pc = self.step(row)
            if not (X.STACK_TOP - X.STACK_SIZE <= self.regs[RSP] <= RSP0):
                raise Halt("stack left the frame at %#x" % pc)
        if self.regs[RSP] != RSP0:
            raise Halt("unbalanced stack at the join")
        if len(stored) != 1:
            raise Halt("per-address store reached %d times" % len(stored))
        return stored[0]


def put_logs(m, logs):
    """Write `logs` (emitter, topics, data) as 0x50-byte alloy `Log`s; returns (cap, ptr, len)."""
    mem = m.memory
    rows = []
    for emitter, topics, data in logs:
        tp = m.bump(max(32 * len(topics), 1))
        mem.put_bytes(tp, b"".join(topics) or bytes(1))
        dp = m.bump(max(len(data), 1))
        mem.put_bytes(dp, data or bytes(1))
        rows.append(u64(len(topics)) + u64(tp) + u64(len(topics)) + u64(BYTES_VT) + u64(dp) + u64(len(data))
                    + u64(0) + emitter + bytes(4))
    base = m.bump(max(LOG * len(rows), 1)) if rows else 8
    if rows:
        mem.put_bytes(base, b"".join(rows))
    return len(rows), base, len(rows)


def read_logs(mem, ptr, n):
    out = []
    for i in range(n):
        r = mem.bytes_at(ptr + LOG * i, LOG)
        tcap, tp, tlen, vt, dp, dlen, _, = struct.unpack_from("<7Q", r)
        out.append((r[0x38:0x4C], [mem.bytes_at(tp + 32 * j, 32) for j in range(tlen)], mem.bytes_at(dp, dlen)))
    return out


def put_bytes_value(m, data):
    p = m.bump(max(len(data), 1))
    m.memory.put_bytes(p, data or bytes(1))
    return u64(BYTES_VT) + u64(p) + u64(len(data)) + u64(0)


def result_bytes(m, tx):
    """The 0x78-byte revm 41 `ExecutionResult` the builder copies into its frame (layout in README.md)."""
    gas = b"".join(u64(v) for v in tx["gas"])
    cap, ptr, n = put_logs(m, tx["logs"])
    out = bytearray(0x78)
    if tx["kind"] == SUCCESS:
        out[0:0x18] = u64(cap + tx.get("spare", 0)) + u64(ptr) + u64(n)
        if tx.get("create"):
            out[0x18] = 1
            out[0x19] = 1
            out[0x1A:0x2E] = b"\xcc" * 20
            out[0x30:0x50] = put_bytes_value(m, b"\x60\x80" * 3)
        else:
            out[0x18] = 0
            out[0x20:0x40] = put_bytes_value(m, b"\x01\x02\x03\x04\x05")
        out[0x50:0x70] = gas
        out[0x70] = 1
    elif tx["kind"] == REVERT:
        out[0:8] = u64(NICHE)
        out[8:0x20] = u64(cap) + u64(ptr) + u64(n)
        out[0x20:0x40] = put_bytes_value(m, b"\x08\xc3\x79\xa0\x00\x00\x00")
        out[0x40:0x60] = gas
    else:
        out[0:8] = u64(NICHE + 1)
        out[8:0x20] = u64(cap) + u64(ptr) + u64(n)
        if tx.get("heap_reason"):
            p = m.bump(5)
            m.memory.put_bytes(p, b"halts")
            out[0x20:0x38] = u64(5) + u64(p) + u64(5)
        else:
            out[0x20:0x38] = u64(NICHE + 3) + u64(0) + u64(0)
        out[0x38:0x58] = gas
    return bytes(out)


def run_block(image, builder, txs, *, cap=4, cum0=0, patches=None):
    b = BUILDERS[builder]
    m = Run(image, patches)
    mem = m.memory
    mem.reset()
    sp = RSP0
    mem.put_bytes(sp + b["map"], u64(0) + u64(8) + u64(0) + u64(0))
    rows = m.bump(ROW * cap) if cap else 8
    mem.put_bytes(sp + b["rows"], u64(cap) + u64(rows) + u64(0))
    mem.put_bytes(sp + b["cum"], u64(cum0))
    per_address = []
    for tx in txs:
        mem.put_bytes(sp + b["result"], result_bytes(m, tx))
        mem.put_bytes(sp + b["addr"], tx["addr"])
        mem.put_bytes(sp + b["txtype"], u64(tx["type"]))
        stored = m.slice(b["start"], b["end"], b["regs"], b["store"])
        per_address.append("%02x=%d" % (tx["addr"][0], stored))
    rcap, rptr, rlen = struct.unpack("<3Q", mem.bytes_at(sp + b["rows"], 24))
    receipts, logs_equal = [], True
    for i in range(rlen):
        r = mem.bytes_at(rptr + ROW * i, ROW)
        lcap, lptr, llen, cum = struct.unpack_from("<4Q", r)
        receipts.append("%d/%d/%d/%d" % (r[0x21], r[0x20], cum, llen))
        if i < len(txs) and read_logs(mem, lptr, llen) != list(txs[i]["logs"]):
            logs_equal = False
    return dict(receipts=receipts, per_address=per_address, cum=struct.unpack("<Q", mem.bytes_at(sp + b["cum"], 8))[0],
                logs_equal=logs_equal, drops=sum(e.startswith("drop") for e in m.events),
                frees=m.events.count("free"), grown=int(rcap != cap), steps=m.steps)


# ---- cases --------------------------------------------------------------------------------------------------

A, B, C = b"\xa1" * 20, b"\xb2" * 20, b"\xc3" * 20


def log(n, ntopics=2):
    return (bytes([0x40 + n]) * 20, [bytes([n, t]) * 16 for t in range(ntopics)], bytes([n]) * (n % 5 * 7))


def tx(kind, gas, *, logs=(), addr=A, type=2, **kw):
    return dict(kind=kind, gas=gas, logs=list(logs), addr=addr, type=type, **kw)


def cases():
    out = [
        ("success-refund", dict(txs=[tx(SUCCESS, (50000, 0, 10000, 0), logs=[log(1), log(2)])])),
        ("floor-wins", dict(txs=[tx(SUCCESS, (30000, 0, 9000, 25000))])),
        ("floor-equal", dict(txs=[tx(SUCCESS, (30000, 0, 9000, 21000))])),
        ("refund-exceeds-spent", dict(txs=[tx(SUCCESS, (1000, 0, 5000, 0)), tx(SUCCESS, (1000, 0, 5000, 21000))])),
        ("state-gas-ignored", dict(txs=[tx(SUCCESS, (60000, 7777, 0, 0))])),
        ("create-output", dict(txs=[tx(SUCCESS, (53000, 0, 0, 0), create=True, logs=[log(3)])])),
        ("revert-gas-and-logs", dict(txs=[tx(REVERT, (45000, 11, 3000, 0), logs=[log(4)])])),
        ("revert-floor", dict(txs=[tx(REVERT, (22000, 0, 4000, 21000))])),
        ("halt-gas-and-logs", dict(txs=[tx(HALT, (100000, 5, 2000, 0), logs=[log(5), log(6, 0)])])),
        ("halt-heap-reason", dict(txs=[tx(HALT, (70000, 0, 0, 0), heap_reason=True)])),
        ("tx-types", dict(txs=[tx(SUCCESS, (21000 + 1000 * t, 0, 0, 0), type=t, addr=bytes([0x10 + t]) * 20)
                               for t in range(5)])),
        ("block-mixed", dict(txs=[tx(SUCCESS, (50000, 0, 4000, 0), logs=[log(1)], addr=A, type=2),
                                  tx(REVERT, (30000, 0, 0, 0), logs=[log(2)], addr=B, type=0),
                                  tx(SUCCESS, (80000, 0, 16000, 0), addr=A, type=4),
                                  tx(HALT, (25000, 0, 0, 0), addr=C, type=1),
                                  tx(SUCCESS, (21000, 0, 0, 21000), addr=B, type=2)])),
        ("cumulative-saturates", dict(txs=[tx(SUCCESS, (MAX - 10, 0, 0, 0), addr=A), tx(SUCCESS, (100, 0, 0, 0), addr=B),
                                           tx(REVERT, (5, 0, 0, 0), addr=C)])),
        ("start-cumulative", dict(txs=[tx(SUCCESS, (21000, 0, 0, 0))], cum0=1_000_000)),
        ("address-saturates", dict(txs=[tx(SUCCESS, (MAX - 3, 0, 0, 0), addr=A), tx(SUCCESS, (50, 0, 0, 0), addr=A)])),
        ("many-addresses", dict(txs=[tx(SUCCESS, (21000 + i, 0, 0, 0), addr=bytes([(i * 37 + 5) & 0xFF]) * 20)
                                                  for i in range(70)]
                                + [tx(SUCCESS, (1000, 0, 0, 0), addr=bytes([(i * 37 + 5) & 0xFF]) * 20)
                                   for i in (0, 17, 63, 64, 69)])),
        ("grow-from-empty", dict(txs=[tx(SUCCESS, (21000, 0, 0, 0), logs=[log(i)]) for i in range(1, 7)], cap=0)),
        ("logs-capacity", dict(txs=[tx(SUCCESS, (40000, 0, 0, 0), logs=[log(7), log(8)], spare=3)])),
    ]
    return out


COLUMNS = ("builder", "case", "receipts", "per_address", "cum", "logs_equal", "drops", "frees", "grown", "txs")


def encode_txs(spec):
    """Inputs for the Rust test: kind:type:address-byte:spent.state.refunded.floor:logs, ';' between."""
    return ";".join("%s:%d:%02x:%s:%d" % (t["kind"], t["type"], t["addr"][0], ".".join(str(v) for v in t["gas"]),
                                          len(t["logs"])) for t in spec["txs"])


def row(builder, name, r, spec):
    return [hex(builder), name, " ".join(r["receipts"]) or "-", " ".join(r["per_address"]) or "-", str(r["cum"]),
            str(int(r["logs_equal"])), str(r["drops"]), str(r["frees"]), str(r["grown"]),
            encode_txs(spec) + "|%d" % spec.get("cum0", 0)]


def run_case(image, builder, spec, patches=None):
    kw = {k: v for k, v in spec.items() if k != "txs"}
    return run_block(image, builder, spec["txs"], patches=patches, **kw)


MUTATIONS = [
    # (address, new byte, description). Each must change at least one case of the first builder.
    (0x29A8181, 0x47, "0x29a817f cmovbe -> cmova: min(spent-refunded, floor) instead of max"),
    (0x29A817A, 0x42, "0x29a8178 cmovae -> cmovb: keep the wrapped difference when refunded > spent"),
    (0x29A8197, 0x43, "0x29a8195 cmovb -> cmovae: cumulative gas wraps instead of saturating"),
    (0x29A815D, 0x74, "0x29a815d jne -> je: revert and halt read each other's gas offset"),
    (0x29A83E5, 0x98, "0x29a83e4 setns bl -> sets bl: the row's success byte (stored at 0x29a8443) inverted"),
]


def static_checks(image):
    """Re-derive the static observations README.md cites; returns a list of failures."""
    bad = []

    def at(va, n):
        return image.blob[image.offset(va):image.offset(va) + n]

    def rel32(va):
        return va + 5 + struct.unpack("<i", at(va + 1, 4))[0]

    for start, end in ((0x29A6B90, 0x29A9E57), (0x5601E50, 0x5605ED6), (0x5605EE0, 0x5609DE8)):
        if tuple(image.fde(start)) != (start, end):
            bad.append("fde %#x" % start)
    relative = image.relative()
    for slot, target in ((0x64E6E38, 0x433E7A0), (0x64E6E40, 0x5962770)):
        if relative.get(slot) != target:
            bad.append("got %#x" % slot)
    # revm call and its Err arm in 0x29a6b90: cmp dword [rsp+0x2e0], 1; jne Ok; Err drops and loops to 0x29a6f08.
    if at(0x29A7BB2, 2) != b"\xff\x15" or 0x29A7BB8 + struct.unpack("<i", at(0x29A7BB4, 4))[0] != 0x64E6E38:
        bad.append("revm call")
    if at(0x29A7BB8, 14) != bytes.fromhex("83bc24e0020000010f85e8000000"):
        bad.append("err test")
    if at(0x29A7C10, 1) != b"\xe9" or rel32(0x29A7C10) != 0x29A6F08:
        bad.append("err loop")
    for call, target in ((0x29A7BFB, 0x29E12D0), (0x29A7C03, 0x29E3F40)):
        if at(call, 1) != b"\xe8" or rel32(call) != target:
            bad.append("err call %#x" % call)
    # The gas arithmetic, byte-identical in the three builders apart from registers and frame offsets.
    gas = {
        0x29A8167: "488b08482b4810488b401841be000000004c0f43f14939c64c0f46f0488b4424504c01f04889c148c7c2ffffffff"
                   "480f42ca480f43c848894c2450",
        0x5603506: "488b08482b4810488b4018bb00000000480f43d94839c3480f46d8488b4424084801d84889c148c7c2ffffffff"
                   "480f42ca480f43c848894c2408",
        0x560750C: "488b08482b4810488b4018bb00000000480f43d94839c3480f46d8488b4424084801d84889c148c7c2ffffffff"
                   "480f42ca480f43c848894c2408",
    }
    for va, code in gas.items():
        if at(va, len(code) // 2) != bytes.fromhex(code):
            bad.append("gas %#x" % va)
    for va, target in ((0x29A81DA, 0x2DB27D0), (0x29A81E7, 0x24221D0), (0x29A83D9, 0x22CE230), (0x29A8436, 0x23217F0),
                       (0x560356B, 0x4DCB460), (0x5603573, 0x4DA4A90), (0x5603772, 0x5AD50F0), (0x56037D0, 0x5B45760),
                       (0x5607579, 0x4DCB460), (0x5607581, 0x4DA4A90), (0x5607780, 0x5AD50F0), (0x56077DB, 0x5B45760)):
        if at(va, 1) != b"\xe8" or rel32(va) != target:
            bad.append("call %#x" % va)
    return bad


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    image = load_image()
    bad = static_checks(image)
    print("static checks: %s" % ("ok" if not bad else "FAILED " + ", ".join(bad)))
    rows, halts = [], 0
    for builder in BUILDERS:
        for name, spec in cases():
            try:
                r = run_case(image, builder, spec)
            except (Halt, X.EvidenceError) as exc:
                halts += 1
                print("HALT %#x %s: %s" % (builder, name, exc))
                continue
            rows.append(row(builder, name, r, spec))
    text = "\t".join(COLUMNS) + "\n" + "".join("\t".join(r) + "\n" for r in rows)
    by_case = {}
    for r in rows:
        by_case.setdefault(r[1], set()).add(tuple(r[2:]))
    differing = sorted(k for k, v in by_case.items() if len(v) != 1)
    bad_logs = [r[1] for r in rows if r[5] != "1"]
    detected = 0
    first = list(BUILDERS)[0]
    for addr, byte, why in MUTATIONS:
        changed = False
        for name, spec in cases():
            base = [r for r in rows if r[0] == hex(first) and r[1] == name]
            try:
                mrow = row(first, name, run_case(image, first, spec, {addr: byte}), spec)
            except (Halt, X.EvidenceError):
                mrow = None
            if not base or mrow != base[0]:
                changed = True
                break
        detected += changed
        print("mutation %s: %s" % ("detected" if changed else "MISSED", why))
    print("rows %d, halts %d, builders disagreeing on %d cases %s, logs differing in %d rows, mutations detected %d/%d"
          % (len(rows), halts, len(differing), differing, len(bad_logs), detected, len(MUTATIONS)))
    path = HERE / "cases.tsv"
    if args.write:
        path.write_text(text)
        print("wrote", path)
    elif not path.exists() or path.read_text() != text:
        print("cases.tsv differs from a fresh interpretation")
        return 1
    ok = not bad and halts == 0 and not differing and not bad_logs and detected == len(MUTATIONS)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
