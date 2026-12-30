#!/usr/bin/env python3
"""Census of the oracle-row reads in node #115, re-derived from the pinned binary (read as data only).

1. Every core::panic::Location whose file is l1/src/clearinghouse/oracle/oracle.rs is decoded from
   its R_X86_64_RELATIVE file pointer.
2. Every rip-relative `lea` in .text that loads one of them is located and mapped to its .eh_frame FDE.
3. For each bounds Location (oracle.rs:433:18 and oracle.rs:438:18) every conditional branch into the
   panic block is found, and the first read through the stride-0x60 row index on the in-bounds path
   is recorded with its displacement.
4. Every call of the timed-price lookup 0x38bb170 (direct or through its GOT slot) is listed.

    python3 census.py            # print the census and compare it with census.tsv
    python3 census.py --write    # regenerate census.tsv
"""
import collections
import pathlib
import re
import struct
import sys

import capstone
from capstone import x86

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[2] / "tools"))
from x86_115 import load_image  # noqa: E402

ORACLE = "l1/src/clearinghouse/oracle/oracle.rs"
TIMED = 0x38BB170
BOUNDS = {(433, 18), (438, 18)}
TERMINATORS = {"jmp", "ret", "ud2", "int3", "hlt"}
_MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
_WIDE = {}
for _r in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
    for _alias in ("r" + _r, "e" + _r, _r):
        _WIDE[_alias] = "r" + _r
for _n in range(8, 16):
    for _suffix in ("", "d", "w", "b"):
        _WIDE["r%d%s" % (_n, _suffix)] = "r%d" % _n


def wide(reg):
    """Map a capstone register id to its 64-bit name (None for no register)."""
    if not reg:
        return None
    name = _MD.reg_name(reg)
    return _WIDE.get(name, name)


def oracle_locations(image):
    rel = image.relative()
    found = {}
    for slot in rel:
        try:
            size, line, column = struct.unpack_from("<QII", image.blob, image.offset(slot) + 8)
            if not 8 < size < 300:
                continue
            path, line, column = image.location(slot, rel)
        except Exception:
            continue
        if path == ORACLE:
            found[slot] = (line, column)
    return found


def lea_sites(image, targets):
    base, text = image.text_bytes()
    sites = []
    for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", text):
        at = m.start()
        disp = struct.unpack_from("<i", text, at + 3)[0]
        target = base + at + 7 + disp
        if target in targets:
            sites.append((base + at, target))
    return sites


def timed_calls(image):
    base, text = image.text_bytes()
    slots = {s for s, a in image.relative().items() if a == TIMED}
    calls = []
    for m in re.finditer(rb"\xe8", text):
        at = m.start()
        if at + 5 <= len(text) and base + at + 5 + struct.unpack_from("<i", text, at + 1)[0] == TIMED:
            calls.append((base + at, "direct"))
    for m in re.finditer(rb"\xff[\x15\x25]", text):
        at = m.start()
        if at + 6 <= len(text) and base + at + 6 + struct.unpack_from("<i", text, at + 2)[0] in slots:
            calls.append((base + at, "got"))
    return sorted(calls)


class Function:
    def __init__(self, image, md, start, end):
        off = image.offset(start)
        self.ins = list(md.disasm(bytes(image.blob[off:off + end - start]), start))
        self.at = {i.address: k for k, i in enumerate(self.ins)}
        self.start, self.end = start, end

    def jcc_into(self, lo, hi):
        out = []
        for i in self.ins:
            if i.group(capstone.CS_GRP_JUMP) and i.mnemonic != "jmp" and i.operands[0].type == x86.X86_OP_IMM:
                if lo <= i.operands[0].imm <= hi:
                    out.append(i)
        return out

    def block_start(self, va):
        """Start of the straight-line block that contains va (walk back to a terminator or call)."""
        k = self.at[va]
        while k > 0:
            prev = self.ins[k - 1]
            if prev.mnemonic in TERMINATORS or prev.group(capstone.CS_GRP_JUMP) or prev.mnemonic == "call":
                break
            k -= 1
        return self.ins[k].address

    def row_read(self, jcc):
        """First access through a stride-0x60 row index on the fallthrough path of jcc.

        Follows at most two direct jmps. Returns (instruction, row displacement) or (None, None)."""
        k = self.at[jcc.address]
        scaled = {}
        for i in self.ins[max(0, k - 24):k]:
            self._track(i, scaled)
        k += 1
        jumps = 0
        for _ in range(40):
            if k >= len(self.ins):
                break
            i = self.ins[k]
            hit = self._access(i, scaled)
            if hit is not None:
                return i, hit
            if i.mnemonic == "jmp" and i.operands[0].type == x86.X86_OP_IMM and jumps < 2 \
                    and i.operands[0].imm in self.at:
                jumps += 1
                k = self.at[i.operands[0].imm]
                continue
            self._track(i, scaled)
            if i.mnemonic in TERMINATORS or i.mnemonic == "call":
                break
            k += 1
        return None, None

    @staticmethod
    def _track(i, scaled):
        """scaled maps a 64-bit register to ("x2", src) | ("x3", None) | ("x96", None) | ("row", offset)."""
        ops = i.operands
        dst = wide(ops[0].reg) if ops and ops[0].type == x86.X86_OP_REG else None
        m = ops[1].mem if len(ops) == 2 and ops[1].type == x86.X86_OP_MEM else None
        if i.mnemonic == "lea" and m.base != 0 and m.base == m.index and m.scale == 2 and m.disp == 0:
            scaled[dst] = ("x3", None)
            return
        if i.mnemonic == "lea" and m.base == 0 and m.index != 0 and m.scale == 2 and m.disp == 0:
            scaled[dst] = ("x2", wide(m.index))
            return
        if i.mnemonic == "add" and dst is not None and len(ops) == 2:
            src = ops[1]
            cur = scaled.get(dst)
            if src.type == x86.X86_OP_REG:
                s = wide(src.reg)
                if cur and cur[0] == "x2" and cur[1] == s:
                    scaled[dst] = ("x3", None)
                    return
                if scaled.get(s, ("",))[0] == "x96":
                    scaled[dst] = ("row", 0)
                    return
                if cur and cur[0] == "x96":
                    scaled[dst] = ("row", 0)
                    return
            if src.type == x86.X86_OP_MEM and cur and cur[0] == "x96":
                scaled[dst] = ("row", 0)
                return
            if src.type == x86.X86_OP_IMM and cur and cur[0] == "row":
                scaled[dst] = ("row", cur[1] + src.imm)
                return
        if i.mnemonic == "shl" and dst is not None and ops[1].type == x86.X86_OP_IMM and ops[1].imm == 5 \
                and scaled.get(dst, ("",))[0] == "x3":
            scaled[dst] = ("x96", None)
            return
        if i.mnemonic == "imul" and len(ops) == 3 and ops[2].type == x86.X86_OP_IMM and ops[2].imm == 0x60:
            scaled[dst] = ("x96", None)
            return
        # Any other write to a tracked register ends its tracking.
        if dst is not None and i.mnemonic not in ("cmp", "test", "push"):
            scaled.pop(dst, None)

    @staticmethod
    def _access(i, scaled):
        if i.mnemonic in ("lea", "nop"):
            return None
        for o in i.operands:
            if o.type != x86.X86_OP_MEM or o.mem.base == x86.X86_REG_RIP:
                continue
            base, index = wide(o.mem.base), wide(o.mem.index)
            if scaled.get(index, ("",))[0] == "x96" and o.mem.scale == 1:
                return o.mem.disp
            if scaled.get(base, ("",))[0] == "x96" and o.mem.index != 0:
                return o.mem.disp
            tag = scaled.get(base)
            if tag and tag[0] == "row" and o.mem.index == 0:
                return tag[1] + o.mem.disp
        return None


def census(image):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    locs = oracle_locations(image)
    sites = lea_sites(image, set(locs))
    funcs = {}
    rows = []
    for va, loc in sites:
        start, end = image.fde(va)
        fn = funcs.get(start) or funcs.setdefault(start, Function(image, md, start, end))
        line, col = locs[loc]
        if va not in fn.at:
            rows.append((start, end, va, line, col, "-", "-", "lea-not-on-boundary"))
            continue
        if (line, col) not in BOUNDS:
            rows.append((start, end, va, line, col, "-", "-", "other"))
            continue
        blk = fn.block_start(va)
        branches = fn.jcc_into(blk, va)
        if not branches:
            rows.append((start, end, va, line, col, "-", "-", "no-branch"))
            continue
        for j in branches:
            read, disp = fn.row_read(j)
            if read is None:
                rows.append((start, end, va, line, col, "%#x" % j.address, "-", "unresolved"))
            else:
                rows.append((start, end, va, line, col, "%#x" % j.address, "%#x" % read.address, "+%#x" % disp))
    return locs, sorted(rows), timed_calls(image)


# Fill, settlement, margin and liquidation entry points whose call closure is checked for the timed price.
ROOTS = {
    0x44859A0: "perp fill (cl_trait.rs:287)",
    0x447FE90: "maker step (clearinghouse.rs:1224)",
    0x4472010: "post-charge margin (clearinghouse.rs:1545)",
    0x4473D10: "margin and liquidation (clearinghouse.rs:214)",
    0x446C200: "clearinghouse.rs:1832 (auto-deleveraging by its strings)",
    0x3C0C8B0: "spot fill settlement",
    0x3C0E500: "spot (cl_trait.rs:717)",
}


def closure(image, root):
    """FDE starts reachable from root through direct calls and RELATIVE GOT calls (indirect calls through
    registers or vtables are counted, not followed)."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    rel = image.relative()
    seen, todo, opaque = {root}, [root], 0
    rip = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+)\]")
    while todo:
        start = todo.pop()
        _, end = image.fde(start)
        off = image.offset(start)
        for i in md.disasm(bytes(image.blob[off:off + end - start]), start):
            if i.mnemonic not in ("call", "jmp"):
                continue
            target = None
            if i.op_str.startswith("0x"):
                target = int(i.op_str, 16)
                if i.mnemonic == "jmp" and start <= target < end:
                    continue
            else:
                m = rip.search(i.op_str)
                if m:
                    disp = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
                    target = rel.get(i.address + i.size + disp)
                elif i.mnemonic == "call":
                    opaque += 1
            if target is None:
                continue
            try:
                s, _ = image.fde(target)
            except Exception:
                continue
            if s == target and s not in seen:
                seen.add(s)
                todo.append(s)
    return seen, opaque


def render(locs, rows, calls, image):
    out = ["# oracle.rs Locations"]
    for slot, (line, col) in sorted(locs.items()):
        out.append("location\t%#x\t%d:%d" % (slot, line, col))
    out.append("# fde_start\tfde_end\tlea\tline:col\tbranch\tread\tword")
    for start, end, va, line, col, br, rd, word in rows:
        out.append("site\t%#x\t%#x\t%#x\t%d:%d\t%s\t%s\t%s" % (start, end, va, line, col, br, rd, word))
    out.append("# timed-price calls: site\tkind\tfde")
    for va, kind in calls:
        s, e = image.fde(va)
        out.append("timed\t%#x\t%s\t%#x..%#x" % (va, kind, s, e))
    return "\n".join(out) + "\n"


def summary(rows):
    by = collections.Counter((line, word) for _, _, _, line, _, _, _, word in rows)
    funcs = collections.defaultdict(set)
    for start, _, _, line, _, _, _, word in rows:
        funcs[(line, word)].add(start)
    return ["%d:%s sites=%d functions=%d" % (line, word, n, len(funcs[(line, word)])) for (line, word), n in sorted(by.items())]


def fmt(starts):
    return "[%s]" % " ".join("%#x" % s for s in sorted(starts))


def violations(rows):
    """Bounds sites whose row read disagrees with the accessor pairing 433:18 -> +0x20, 438:18 -> +0x0."""
    want = {433: "+0x20", 438: "+0x0"}
    return [r for r in rows if r[3] in want and r[7] not in (want[r[3]], "unresolved")]


def self_test(image):
    """Mutation controls on in-memory copies of the #115 bytes; each must change the census."""
    from x86_115 import Image
    failures = []
    base_locs, base_rows, _ = census(image)
    # 1. A 433 read displacement +0x20 -> +0x28 (movq 0x20(%rax,%rcx),%r8 at 0x22e58b5; disp8 is its last byte).
    blob = bytearray(image.blob)
    at = image.offset(0x22E58B5)
    ok = blob[at + 4] == 0x20
    blob[at + 4] = 0x28
    rows = census(Image(bytes(blob)))[1]
    hit = [r for r in rows if r[6] == "0x22e58b5"]
    ok = ok and hit and hit[0][7] == "+0x28" and violations(rows)
    print("mutation 433 read disp +0x20 -> +0x28 at 0x22e58b5:", "detected" if ok else "MISSED")
    if not ok:
        failures.append("disp")
    # 2. Retarget the 438:18 Location lea at 0x448959f to a 433:18 Location: the +0x0 reads become violations.
    blob = bytearray(image.blob)
    at = image.offset(0x448959F)
    disp = struct.unpack_from("<i", blob, at + 3)[0]
    old = 0x448959F + 7 + disp
    new = next(slot for slot, lc in sorted(base_locs.items()) if lc == (433, 18))
    ok = base_locs.get(old) == (438, 18)
    struct.pack_into("<i", blob, at + 3, new - (0x448959F + 7))
    rows = census(Image(bytes(blob)))[1]
    ok = ok and len(violations(rows)) == 2
    print("mutation 438 Location -> 433 at 0x448959f:", "detected" if ok else "MISSED")
    if not ok:
        failures.append("location")
    # 3. Point GOT slot 0x64e6d20 (cross-margin fold 0x3beb980, called by 0x4472010) at the timed lookup.
    mutated = Image(image.blob)
    rel = dict(image.relative())
    ok = rel.get(0x64E6D20) == 0x3BEB980
    rel[0x64E6D20] = TIMED
    mutated.relative_map = rel
    seen, _ = closure(mutated, 0x4472010)
    ok = ok and TIMED in seen and TIMED not in closure(image, 0x4472010)[0]
    print("mutation GOT 0x64e6d20 -> 0x38bb170, closure of 0x4472010:", "detected" if ok else "MISSED")
    if not ok:
        failures.append("closure")
    return failures


def main(argv):
    image = load_image()
    if "--self-test" in argv:
        failures = self_test(image)
        print("self-test: FAIL %s" % failures if failures else "self-test: ok")
        return 1 if failures else 0
    locs, rows, calls = census(image)
    bad = violations(rows)
    print("pairing violations: %d" % len(bad))
    text = render(locs, rows, calls, image)
    for line in summary(rows):
        print(line)
    print("timed-price calls: %d" % len(calls))
    timed_fns = {image.fde(va)[0] for va, _ in calls}
    readers = collections.defaultdict(set)
    for start, _, _, line, _, _, _, word in rows:
        readers[word].add(start)
    for root, name in ROOTS.items():
        seen, opaque = closure(image, root)
        print("closure %#x %s: %d functions, %d register calls not followed; timed lookup %s, timed callers %d, "
              "+0x20 readers %s, +0x0 readers %s" % (
                  root, name, len(seen), opaque, "REACHED" if TIMED in seen else "not reached",
                  len(seen & timed_fns), fmt(seen & readers["+0x20"]), fmt(seen & readers["+0x0"])))
        if TIMED in seen:
            bad.append(root)
    path = HERE / "census.tsv"
    if "--write" in argv:
        path.write_text(text, encoding="utf-8")
        print("wrote", path.name)
        return 0
    if bad:
        print("FAIL: pairing violations or timed lookup reached")
        return 1
    if not path.exists() or path.read_text(encoding="utf-8") != text:
        print("census.tsv differs from the re-derived census")
        return 1
    print("census.tsv: equal")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
