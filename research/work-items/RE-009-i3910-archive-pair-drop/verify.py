#!/usr/bin/env python3
"""RE-009 #3910: run #115 0x26b51d0, the drop glue of the range scan's (height, CheckedArchiveRow) pair.

0x26b51d0..0x26b5488 (696 B, one FDE) has one caller, the landing pad at 0x26984f8 of the range scan
0x2698000, which passes the pair it built at rsp+0x110 (height, then the 0x3e0-byte row copied from the
decoder result at 0x269838c..0x26983af). The glue is run here as target code in the shared
tools/x86_115.py (unmodified) over synthetic pairs. The out-of-line drops it calls are hooked and their
arguments recorded: the BlockBody drop 0x26ac2d0, the ReceiptWire drop 0x2310540, the
`Vec<SystemTxWire>` element drop 0x2327e80, the slice drop 0x24af750 of (Address, UniqueMap) entries,
the BTreeMap IntoIter drop 0x24812e0, the bytes::Bytes vtable drop slot (+0x20) and jemalloc sdallocx.
Every recorded call and sized free must equal a Python reference of Rust drop order and std semantics
(Vec, VecDeque::as_mut_slices, BTreeMap::into_iter) over the production layout of
src/node115-db/archive-block (EvmArchiveBlock<CheckedBlock, ReceiptWire, SystemTxWire, ReadPrecompileCalls,
Address>), with the row 8 bytes into the pair. The node is never executed; no network.

    python3 -B research/work-items/RE-009-i3910-archive-pair-drop/verify.py [--write]
"""
import argparse
import hashlib
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GLUE, GLUE_END = 0x26B51D0, 0x26B5488
SCAN, SCAN_END, LANDING_CALL = 0x2698000, 0x26985CC, 0x26984F8
BODY, RECEIPT, SYSTEM_VEC, ENTRY_SLICE, MAP_ITER = 0x26AC2D0, 0x2310540, 0x2327E80, 0x24AF750, 0x24812E0
SDALLOCX_SLOT, SDALLOCX = 0x64DF4A0, 0x635DE30
MIN = 1 << 63
# Direct rel32 calls in the glue, in address order (normal path, then the unwind paths).
CALLS = [BODY, RECEIPT, SYSTEM_VEC, MAP_ITER, ENTRY_SLICE, ENTRY_SLICE, ENTRY_SLICE, 0x63F0A50, BODY, 0x26B3210,
         RECEIPT, 0x26B5BA0, 0x26AD4F0, 0x63F0A50]
# Pair offsets (row + 8) read by the glue. (address, raw bytes, meaning)
FACTS = [
    (0x26983A7, "4c89bc2410010000", "scan: height stored at pair +0 (rsp+0x110)"),
    (0x26983AF, "4c89ac2418010000", "scan: decoder word 0 stored at pair +8 (row +0)"),
    (0x269838C, "bad8030000", "scan: memcpy 0x3d8 more row bytes to pair +0x10"),
    (0x26984F0, "488dbc2410010000", "landing pad: rdi = &pair"),
    (0x26B51E0, "488b4748", "Bytes vtable at pair +0x48 (row +0x40)"),
    (0x26B51E4, "488b7750", "Bytes ptr at pair +0x50"),
    (0x26B51E8, "4883c760", "Bytes data passed by reference: rdi = &pair+0x60 (bytes < 1.12.0)"),
    (0x26B51EC, "488b5358", "Bytes len at pair +0x58"),
    (0x26B51F0, "ff5020", "Vtable.drop slot +0x20"),
    (0x26B51F3, "488dbb38030000", "BlockBody at pair +0x338 (row +0x330)"),
    (0x26B51FF, "488bbb88030000", "receipts ptr at pair +0x388 (Vec at row +0x378)"),
    (0x26B5216, "4c8d7f28", "ReceiptWire stride 0x28"),
    (0x26B524A, "4c8dbb98030000", "system_txs Vec at pair +0x398 (row +0x390)"),
    (0x26B5268, "48c1e005", "SystemTxWire size 0x120 = (cap << 5) * 9"),
    (0x26B5278, "488bb3b0030000", "read_precompile_calls L1Map at pair +0x3b0 (row +0x3a8)"),
    (0x26B5282, "48f7d8", "neg cap: overflow only for cap == isize::MIN (Large BTreeMap arm)"),
    (0x26B5333, "486bf838", "(Address, UniqueMap) entry size 0x38"),
]
H = x.HEAP_BASE
PAIR, VTABLE, BUMP = H + 0x1000, H + 0x800, H + 0x10000
BYTES_DROP = 0xFEED0000


def vectors():
    receipts = [(0, 0), (4, 0), (3, 3), (5, 2)]
    systems = [(0, 0), (2, 2), (7, 1)]
    maps = [("small", 0, 0, 0), ("small", 4, 0, 0), ("small", 4, 0, 4), ("small", 4, 1, 3), ("small", 4, 3, 3),
            ("small", 8, 6, 5), ("small", 8, 7, 1), ("small", 5, 4, 2), ("small", 6, 2, 0), ("small", 3, 0, 2),
            ("large", None, 0, 0), ("large", 1, 0, 3), ("large", 1, 2, 40)]
    for r in receipts:
        for s in systems:
            for mp in maps:
                yield r, s, mp


def reference(pair, r, s, mp, bufs):
    """Rust drop order of (u64, row) for the production layout (row at pair + 8)."""
    row = pair + 8
    out = [("bytes.drop", row + 0x58, 0xB0B0, 0x11), ("BlockBody", row + 0x330)]
    rcap, rlen = r
    out += [("ReceiptWire", bufs["r"] + 0x28 * i) for i in range(rlen)]
    if rcap:
        out.append(("free", bufs["r"], rcap * 0x28))
    out.append(("Vec<SystemTxWire>::drop", row + 0x390))
    if s[0]:
        out.append(("free", bufs["s"], s[0] * 0x120))
    kind, cap, head, length = mp
    if kind == "small":
        # VecDeque::as_mut_slices: [head, head + len) wrapped at cap
        if length:
            first = min(length, cap - head)
            out.append(("[(Address, UniqueMap)]", bufs["m"] + 0x38 * head, first))
            out.append(("[(Address, UniqueMap)]", bufs["m"], length - first))
        else:
            out += [("[(Address, UniqueMap)]", bufs["m"], 0)] * 2
        if cap:
            out.append(("free", bufs["m"], cap * 0x38))
    else:
        root = bufs["m"] if cap else 0
        # BTreeMap::into_iter: front and back are Root(root, height) when the root exists; length = len
        if root:
            out.append(("IntoIter", (1, 0, root, head, 1, 0, root, head, length)))
        else:
            out.append(("IntoIter", (0, 0, 0)))
    return out


class Run:
    def __init__(self, image, patches=None):
        m = self.m = x.Machine(image, patches or {})
        relative = image.relative()
        got = image.named[".got"]
        m.memory.statics.update({slot: value for slot, value in relative.items()
                                 if got["address"] <= slot < got["address"] + got["size"]})
        assert relative[SDALLOCX_SLOT] == SDALLOCX
        m.slots = {SDALLOCX: self.sdallocx, BYTES_DROP: self.bytes_drop}
        m.calls = {BODY: self.rec("BlockBody"), RECEIPT: self.rec("ReceiptWire"),
                   SYSTEM_VEC: self.rec("Vec<SystemTxWire>::drop"), ENTRY_SLICE: self.slice, MAP_ITER: self.iter}
        hooked = frozenset(m.slots) | frozenset(m.calls)

        class Native:
            def __contains__(self, va):
                return va not in hooked

        m.real = Native()

    def rec(self, name):
        def hook(m):
            self.log.append((name, m.regs[x.RDI]))
        return hook

    def slice(self, m):
        self.log.append(("[(Address, UniqueMap)]", m.regs[x.RDI], m.regs[x.RSI]))

    def iter(self, m):
        # IntoIter { front: Option<LazyLeafHandle>, back: Option<LazyLeafHandle>, length }; the handle
        # words are only defined when the option tag is 1
        words = tuple(self.m.memory.read(m.regs[x.RDI] + 8 * i, 8) for i in range(9))
        self.log.append(("IntoIter", words if words[0] == 1 else (words[0], words[4], words[8])))

    def bytes_drop(self, m):
        self.log.append(("bytes.drop", m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]))

    def sdallocx(self, m):
        self.log.append(("free", m.regs[x.RDI], m.regs[x.RSI]))
        assert m.regs[x.RDX] == 0, "sdallocx flags"

    def drop(self, r, s, mp):
        m, mem = self.m, self.m.memory
        mem.reset(x.HEAP_SIZE)
        self.log = []
        bufs = {"r": BUMP, "s": BUMP + 0x10000, "m": BUMP + 0x20000}
        mem.write(VTABLE + 0x20, 8, BYTES_DROP)
        mem.write(PAIR, 8, 0x1234)  # height: not read
        row = PAIR + 8
        for off, value in ((0x40, VTABLE), (0x48, 0xB0B0), (0x50, 0x11), (0x58, 0xDA7A)):
            mem.write(row + off, 8, value)
        for base, (cap, length), buf in ((0x378, r, bufs["r"]), (0x390, s, bufs["s"])):
            for i, value in enumerate((cap, buf if cap else 8, length)):
                mem.write(row + base + 8 * i, 8, value)
        kind, cap, head, length = mp
        if kind == "small":
            words = (cap, bufs["m"] if cap else 8, head, length)
        else:
            words = (MIN, bufs["m"] if cap else 0, head, length)
        for i, value in enumerate(words):
            mem.write(row + 0x3A8 + 8 * i, 8, value)
        m.run(GLUE, {x.RDI: PAIR})
        if kind == "small" and not cap:
            bufs["m"] = 8
        return self.log, reference(PAIR, r, s, mp, bufs)


MUTANTS = {
    "receipt stride 0x20 (lea 0x28 -> 0x20)": {0x26B5219: 0x20},
    "wrap test inverted (cmovae -> cmovb)": {0x26B52E8: 0x42},
    "Large arm on no overflow (jno -> jo)": {0x26B5285: 0x70},
    "system buffer size cap << 4": {0x26B526B: 0x04},
    "entry size 0x30 (imul 0x38 -> 0x30)": {0x26B5336: 0x30},
    "Bytes data at +0x58 (add 0x60 -> 0x58)": {0x26B51EB: 0x58},
}


def check_static(image):
    for va, raw, meaning in FACTS:
        off = image.offset(va)
        got = bytes(image.blob[off:off + len(raw) // 2]).hex()
        assert got == raw, "%#x %s: %s != %s" % (va, meaning, got, raw)
    assert image.exact_fde(GLUE) == (GLUE, GLUE_END)
    assert image.exact_fde(SCAN) == (SCAN, SCAN_END)
    found = [row.target for row in x.decode_range(image, GLUE, GLUE_END)
             if row.op == "call" and getattr(row, "target", None) is not None]
    assert found == CALLS, [hex(t) for t in found]
    # one direct caller in .text: the scan landing pad
    text = image.named[".text"]
    base = text["address"]
    start = image.offset(base)
    code = bytes(image.blob[start:start + text["size"]])
    callers = []
    for opcode in (b"\xe8", b"\xe9"):
        i = code.find(opcode)
        while i != -1 and i + 5 <= len(code):
            if base + i + 5 + struct.unpack_from("<i", code, i + 1)[0] == GLUE:
                callers.append(base + i)
            i = code.find(opcode, i + 1)
    callers.sort()
    assert callers == [LANDING_CALL], [hex(c) for c in callers]
    return len(found), callers


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(blob).hexdigest() == SHA256
    image = x.load_image()
    ncalls, callers = check_static(image)
    print(SHA256, "facts", len(FACTS), "direct calls", ncalls, "callers", [hex(c) for c in callers])
    run, lines = Run(image), []
    for r, s, mp in vectors():
        got, ref = run.drop(r, s, mp)
        if got != ref:
            raise SystemExit("%r %r %r:\n target    %r\n reference %r" % (r, s, mp, got, ref))
        lines.append("%d/%d\t%d/%d\t%s\t%s" % (*r, *s, ",".join(str(v) for v in mp),
                                              ";".join(e[0] for e in got)))
    text = "# receipts cap/len\tsystem_txs cap/len\tL1Map (kind,cap|root,head|height,len)\tcalls (target = reference)\n"
    text += "\n".join(lines) + "\n"
    out = PACKET / "vectors.tsv"
    if args.write:
        out.write_text(text)
    assert out.read_text() == text, "vectors.tsv differs"
    print("vectors", len(lines), "equal to the reference; target instructions executed", len(run.m.seen))
    for name, patch in MUTANTS.items():
        mutant, diverged = Run(image, patch), 0
        for r, s, mp in vectors():
            try:
                got, ref = mutant.drop(r, s, mp)
            except (x.Halt, AssertionError):
                got, ref = None, True
            diverged += got != ref
        assert diverged, name
        print("mutant rejected: %-42s %d vectors differ" % (name, diverged))


if __name__ == "__main__":
    main()
