#!/usr/bin/env python3
"""RE-005 #3907: the #115 varint writers that take a byte-order argument, interpreted in both byte orders.

Bodies (FDE extents checked):
  0x2935e30..0x29360d8  u64 varint into Vec<u8> {cap, ptr, len} at [rsi]; value in rcx, byte order in dl
  0x2935c50..0x2935e2c  u32 varint, same interface
  0x231e050..0x231e0de  byte-vector growth of this code unit, with its allocator 0x231dc90..0x231dd79

Each value crosses every width, in both byte orders (dl = 0 and dl = 1), from a vector that is full
exactly at the marker or at the 2-, 4- or 8-byte payload. Each row that allocates is repeated with its
first, second, ... allocation request refused. The ELF is read as data after its SHA-256 check
(tools/x86_115.py) and never executed.

    python3 research/work-items/RE-005-i3907-ordered-varint-emulation/verify.py          # check
    python3 research/work-items/RE-005-i3907-ordered-varint-emulation/verify.py --write  # regenerate
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

OUT_TSV = HERE / "vectors.tsv"
SUMMARY = HERE / "verification.json"

ORD_U64, ORD_U32, GROW, FINISH = 0x2935E30, 0x2935C50, 0x231E050, 0x231DC90
BODIES = {ORD_U64: 0x29360D8, ORD_U32: 0x2935E2C, GROW: 0x231E0DE, FINISH: 0x231DD79}
MALLOC, REALLOC, FATAL = 0x6355830, 0x635A7A0, 0x141E264
SLOTS = {0x64DF480: MALLOC, 0x64DF588: REALLOC, 0x64DF498: FATAL}
MEMCPY_SLOT, MEMCPY = 0x64DF508, 0xF0000100
OK = 8
M = (1 << 64) - 1

RESULT, CELL = X.HEAP_BASE + 0x100, X.HEAP_BASE + 0x200
ARENA, USED = X.HEAP_BASE + 0x1000, 0x10000

VALUES = (0, 1, 250, 251, 252, 0x1234, 0xFFFF, 0x10000, 0x12345678, 0xFFFFFFFF, 1 << 32, M, 0x0123456789ABCDEF)
U32_VALUES = tuple(v for v in VALUES if v <= 0xFFFFFFFF)
ORDERS = (0, 1)
PREFILL = (0, 5)
FREE = tuple(range(11))
NAMES = {ORD_U64: "u64", ORD_U32: "u32"}


class Rig(X.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.real = frozenset(BODIES)
        self.memory.statics.update(SLOTS)
        self.memory.statics[MEMCPY_SLOT] = MEMCPY
        self.slots = {MALLOC: self.malloc, REALLOC: self.realloc, FATAL: self.fatal, MEMCPY: self.memcpy}

    def begin(self, refuse):
        self.memory.reset(USED)
        self.requests, self.refuse, self.arena, self.sizes = [], refuse, ARENA, {}

    def take(self, size):
        self.requests.append(size)
        if len(self.requests) == self.refuse:
            return 0
        at, self.arena = self.arena, self.arena + (size + 31 & ~15)
        if self.arena > X.HEAP_BASE + USED:
            raise X.Halt("hook arena exhausted")
        self.sizes[at] = size
        return at

    def malloc(self, m):
        m.regs[X.RAX] = self.take(m.regs[X.RDI])

    def realloc(self, m):
        old, size = m.regs[X.RDI], m.regs[X.RSI]
        at = self.take(size)
        if at:
            m.memory.copy(at, old, min(self.sizes[old], size))
        m.regs[X.RAX] = at

    def memcpy(self, m):
        if m.regs[X.RDX]:
            m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
        m.regs[X.RAX] = m.regs[X.RDI]

    def fatal(self, m):
        raise X.Panicked((m.regs[X.RDI], m.regs[X.RSI]))


def run(rig, entry, value, order, prefill, free, refuse):
    rig.begin(refuse)
    mem = rig.memory
    cap = prefill + free
    data = 1
    if cap:
        data, rig.arena = rig.arena, rig.arena + (cap + 31 & ~15)
        rig.sizes[data] = cap
        mem.put_bytes(data, bytes(0xA0 + i for i in range(prefill)))
    mem.put_bytes(CELL, struct.pack("<QQQ", cap, data, prefill))
    try:
        rig.run(entry, {X.RDI: RESULT, X.RSI: CELL, X.RDX: order, X.RCX: value})
        if mem.read(RESULT, 8) != OK:
            raise X.Halt("writer returned an error word")
        outcome = "ok"
    except X.Panicked as stop:
        if stop.args[0] != (1, rig.requests[-1]):
            raise X.Halt("unexpected fatal arguments %r" % (stop.args[0],))
        outcome = "refused"
    cap_out, ptr, size = struct.unpack("<QQQ", mem.bytes_at(CELL, 24))
    return outcome, cap_out, size, mem.bytes_at(ptr, size) if size else b"", tuple(rig.requests)


def rows(rig):
    out = []
    for entry in (ORD_U64, ORD_U32):
        for value in (VALUES if entry == ORD_U64 else U32_VALUES):
            for order in ORDERS:
                for prefill in PREFILL:
                    for free in FREE:
                        first = run(rig, entry, value, order, prefill, free, 0)
                        for refuse in range(len(first[4]) + 1):
                            r = first if refuse == 0 else run(rig, entry, value, order, prefill, free, refuse)
                            out.append((NAMES[entry], value, order, prefill, free, refuse, r[0], r[1], r[2],
                                        r[3].hex() or "-", ",".join(map(str, r[4])) or "-"))
    return ["\t".join(map(str, r)) for r in out]


def render(lines):
    header = "fn\tvalue\torder\tprefill\tfree\trefuse\toutcome\tcap\tlen\tbytes\trequests"
    for line in lines:
        if "\n" in line or "\r" in line or line.count("\t") != header.count("\t"):
            raise ValueError('render row does not match TSV header columns: %r' % (line,))
    return "\n".join([header, *lines]) + "\n"


def coverage(image, seen):
    result = {}
    for start, end in BODIES.items():
        starts = [row.va for row in X.decode_range(image, start, end)]
        missed = [va for va in starts if va not in seen]
        result["%#x" % start] = {"instructions": len(starts), "interpreted": len(starts) - len(missed),
                                 "not_reached": ["%#x" % va for va in missed]}
    return result


def call_census(image):
    """Every direct call to the two writers in .text, and the byte order each one passes.

    A must-analysis over each containing FDE, following fall-through and direct jumps from the FDE start:
    edx is known zero after `xor edx, edx` and unknown after any other write to rdx/edx/dx/dl/dh or any call.
    Instructions the walk from the FDE start does not reach (jump-table targets) become roots with edx unknown.
    """
    import capstone
    from capstone import x86_const as R
    base, text = image.text_bytes()
    found = {}
    at = text.find(b"\xe8")
    while at != -1 and at + 5 <= len(text):
        dest = base + at + 5 + struct.unpack_from("<i", text, at + 1)[0]
        if dest in (ORD_U64, ORD_U32):
            found[base + at] = dest
        at = text.find(b"\xe8", at + 1)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    dx = {R.X86_REG_RDX, R.X86_REG_EDX, R.X86_REG_DX, R.X86_REG_DL, R.X86_REG_DH}
    sites, functions = {}, {}
    for site in sorted(found):
        start, end = image.fde(site)
        if start not in functions:
            code = image.blob[image.offset(start):image.offset(start) + (end - start)]
            functions[start] = {i.address: i for i in md.disasm(code, start)}
        insns = functions[start]
        # Roots: the FDE start, then (in address order) every instruction the walk has not reached, such as
        # jump-table targets. All roots start with edx unknown.
        state, work, order = {}, [], sorted(insns)
        for root in order:
            if root in state:
                continue
            state[root] = False
            work.append(root)
            walk(insns, state, work, start, end, dx)
        if site not in insns:
            raise X.EvidenceError("call site %#x is not an instruction start" % site)
        sites["%#x" % site] = {"callee": "%#x" % found[site], "function": "%#x" % start,
                               "byte_order": 0 if state[site] else "unknown"}
    return sites


def walk(insns, state, work, start, end, dx):
    """Propagate 'edx is known zero' along fall-through and direct jumps; the meet is AND."""
    import capstone

    while work:
        va = work.pop()
        insn = insns.get(va)
        if insn is None:
            continue
        zero = state[va]
        if insn.mnemonic == "xor" and insn.op_str == "edx, edx":
            zero = True
        elif insn.group(capstone.CS_GRP_CALL) or dx & set(insn.regs_access()[1]):
            zero = False
        nexts = []
        if insn.group(capstone.CS_GRP_JUMP):
            op = insn.operands[0]
            if op.type == capstone.CS_OP_IMM:
                nexts.append(op.imm)
            if insn.mnemonic != "jmp":
                nexts.append(va + insn.size)
        elif not insn.group(capstone.CS_GRP_RET) and insn.mnemonic not in ("ud2", "int3"):
            nexts.append(va + insn.size)
        for nxt in nexts:
            if start <= nxt < end and (nxt not in state or (state[nxt] and not zero)):
                state[nxt] = zero if nxt not in state else (state[nxt] and zero)
                work.append(nxt)


# One-byte edits; each must change rows.
MUTANTS = (
    (0x2935E89, 0x74, 0x75, "0x2935e30: 2-byte payload swapped for order 0 instead of order 1"),
    (0x2935ED5, 0x74, 0x75, "0x2935e30: 4-byte payload swapped for order 0 instead of order 1"),
    (0x2935F12, 0x74, 0x75, "0x2935e30: 8-byte payload swapped for order 0 instead of order 1"),
    (0x2935F20, 0x07, 0x08, "0x2935e30: reserve for the 8-byte payload when 8 or fewer bytes are free"),
    (0x2935CA6, 0x74, 0x75, "0x2935c50: 2-byte payload swapped for order 0 instead of order 1"),
    (0x2935CE6, 0x74, 0x75, "0x2935c50: 4-byte payload swapped for order 0 instead of order 1"),
    (0x2935C5C, 0xFB, 0xFC, "0x2935c50: one-byte threshold 252 instead of 251"),
)


def main():
    image = X.load_image()
    relative = image.relative()
    for slot, target in SLOTS.items():
        if relative.get(slot) != target:
            raise X.EvidenceError("slot %#x -> %#x" % (slot, relative.get(slot, 0)))
    kinds = {slot: kind for slot, kind, _, _ in image.relocations()}
    if kinds.get(MEMCPY_SLOT) != 6:
        raise X.EvidenceError("memcpy slot is not GLOB_DAT")
    for start, end in BODIES.items():
        if image.exact_fde(start) != (start, end):
            raise X.EvidenceError("FDE extent changed at %#x" % start)
    census = call_census(image)
    # Census control: turn `xor edx, edx` at 0x2cd6e55 into `xor eax, eax`; the next call must lose its order.
    if image.blob[image.offset(0x2CD6E55):image.offset(0x2CD6E55) + 2] != b"\x31\xd2":
        raise X.EvidenceError("census control bytes changed")
    patched = bytearray(image.blob)
    patched[image.offset(0x2CD6E56)] = 0xC0
    control = call_census(X.Image(bytes(patched)))
    if [k for k, row in control.items() if row["byte_order"] != 0] != ["0x2cd6e5a"]:
        raise X.EvidenceError("census control not detected")
    rig = Rig(image)
    lines = rows(rig)
    text = render(lines)
    reference = set(lines)
    controls = []
    for va, original, replacement, label in MUTANTS:
        if image.blob[image.offset(va)] != original:
            raise X.EvidenceError("mutant byte at %#x is not %#x" % (va, original))
        mutant = Rig(image, {va: replacement})
        try:
            changed = sum(1 for line in rows(mutant) if line not in reference)
        except (X.Halt, X.EvidenceError) as exc:
            changed = "halt: %s" % exc
        if changed == 0:
            raise X.EvidenceError("mutant not detected: %s" % label)
        controls.append({"va": "%#x" % va, "from": "%#04x" % original, "to": "%#04x" % replacement,
                         "label": label, "changed_rows": changed})
    counts = {}
    for line in lines:
        f = line.split("\t")
        key = "%s order %s" % (f[0], f[2])
        counts.setdefault(key, {}).setdefault(f[6], 0)
        counts[key][f[6]] += 1
    summary = {
        "target_sha256": X.SHA256,
        "rows": len(lines),
        "outcomes": counts,
        "call_sites": census,
        "call_sites_byte_order_0": sum(1 for row in census.values() if row["byte_order"] == 0),
        "call_site_control": "xor edx,edx at 0x2cd6e55 -> xor eax,eax makes 0x2cd6e5a unknown",
        "vectors_sha256": hashlib.sha256(text.encode()).hexdigest(),
        "coverage": coverage(image, rig.seen),
        "mutants": controls,
    }
    blob = json.dumps(summary, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        OUT_TSV.write_text(text)
        SUMMARY.write_text(blob)
        print("WROTE %d rows" % len(lines))
        return 0
    if OUT_TSV.read_text() != text or SUMMARY.read_text() != blob:
        print("MISMATCH: vectors.tsv or verification.json differs from the target", file=sys.stderr)
        return 1
    print("OK: %d rows from #115 0x2935e30 0x2935c50 in both byte orders; %d target mutants detected"
          % (len(lines), len(controls)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
