#!/usr/bin/env python3
"""RE-010 #3919: independent check of the #115 validator-entry twins 0x560fa10 and 0x55fbb50.

The registry counts 0x560fa10 (wave3 twin record) and 0x55fbb50 (exact-copy record) as copies of the matched
validator entry 0x2c77640 and its wrapper 0x2c6bad0. This script re-derives that claim from the pinned binary and
the registered source bodies, without reading the registry's comparison results:

* exact FDE extents of the four functions;
* every pc-relative field that leaves its function, found by capstone in the target bytes (call/jmp/jcc rel32,
  rip-relative memory operands), with its #115 destination;
* each twin against the registered rebuilt body (the rebuilt.hex excerpts the windows cite) and against its matched
  original: equal bytes outside those fields, and the same field offsets and widths;
* each pair of destinations: the same address, or equivalent ones, decided recursively: two functions are
  equivalent when their FDEs have the same size, equal bytes outside their outgoing fields and equivalent
  destinations in every field; a GOT slot is followed through its R_X86_64_RELATIVE addend (a GLOB_DAT import must
  be the same slot); a Location record compares by path, line and column;
* the relocation lists the registry cites (offset, width and, where recorded, the bound target) against the
  derived fields.

Writes nothing unless --write is given, which regenerates pairs.tsv; without it the derived table must match.
The captured binary is not executed.
"""
import argparse
import json
import pathlib
import sys

from capstone import CS_ARCH_X86, CS_GRP_CALL, CS_GRP_JUMP, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import SHA256, Image, load_image  # noqa: E402

TABLE = HERE / "pairs.tsv"
PAIRS = (  # original (matched window), twin (registered copy), registered source excerpt and relocation list
    dict(name="validator entry", original=0x2C77640, twin=0x560FA10, size=1381,
         source=("research/work-items/RE-010-node115-callers-and-handler-twins-wave3/rebuilt.hex", 4850),
         original_source=("research/work-items/RE-008-node115-staking-identity-batch-8/bodies.bin", 0),
         records=[("research/work-items/RE-010-node115-callers-and-handler-twins-wave3/records.json", 4, "twin"),
                  ("research/work-items/RE-008-node115-staking-identity-batch-8/records.json", 0, "original")]),
    dict(name="self-delegation wrapper", original=0x2C6BAD0, twin=0x55FBB50, size=285,
         source=("research/work-items/RE-010-i3919-exchange-ok-or-forward/rebuilt.hex", 0),
         original_source=("research/work-items/RE-010-i3919-exchange-ok-or-forward/rebuilt.hex", 0),
         records=[("research/work-items/RE-001-node115-exact-copy-registration/strict.json", 706, "twin"),
                  ("research/work-items/RE-010-i3919-exchange-ok-or-forward/bindings.json", 0, "original")]),
)
GLOB_DAT, RELATIVE = 6, 8
DEPTH = 12


class Failure(Exception):
    pass


class Checker:
    def __init__(self, image):
        self.image = image
        self.relative = image.relative()
        self.imports = {slot: symbol for slot, kind, _, symbol in image.relocations() if kind == GLOB_DAT}
        self.cs = Cs(CS_ARCH_X86, CS_MODE_64)
        self.cs.detail = True
        self.memo = {}
        self.functions = set()   # function pairs compared (distinct addresses)
        self.rows = []

    def code(self, start, end):
        base = self.image.offset(start)
        return bytes(self.image.blob[base:base + end - start])

    def fields(self, start, end):
        """Outgoing pc-relative fields of [start, end): (offset, width, destination, kind)."""
        data = self.code(start, end)
        out, covered = [], start
        insns = list(self.cs.disasm(data, start))
        for k, insn in enumerate(insns):
            if insn.address != covered:
                raise Failure("decode gap at %#x" % covered)
            covered = insn.address + insn.size
            branch = insn.group(CS_GRP_JUMP) or insn.group(CS_GRP_CALL)
            for op in insn.operands:
                if branch and op.type == X86_OP_IMM and insn.imm_size:
                    if not start <= op.imm < end:
                        kind = "call" if insn.group(CS_GRP_CALL) else "jump"
                        out.append((insn.address - start + insn.imm_offset, insn.imm_size, op.imm, kind))
                elif op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    if op.mem.index or not insn.disp_size:
                        raise Failure("unexpected rip-relative form at %#x" % insn.address)
                    out.append((insn.address - start + insn.disp_offset, insn.disp_size,
                                insn.address + insn.size + op.mem.disp, self.table(insns, k) or "data"))
        if covered != end:
            raise Failure("decode stopped at %#x before %#x" % (covered, end))
        return out

    @staticmethod
    def table(insns, k):
        """`cmp idx, n; ja; lea base, [rip+t]; movsxd r, [base+idx*4]; add r, base; jmp r`: a table of n + 1 rel32."""
        if k < 2 or k + 3 >= len(insns):
            return None
        shape = [i.mnemonic for i in insns[k - 2:k + 4]]
        if shape != ["cmp", "ja", "lea", "movsxd", "add", "jmp"] or insns[k - 2].operands[1].type != X86_OP_IMM:
            return None
        return "table:%d" % (insns[k - 2].operands[1].imm + 1)

    def table_offsets(self, table, count, start, end):
        """Function offsets the rel32 entries of a jump table reach; each must land inside [start, end)."""
        base = self.image.offset(table)
        out = []
        for i in range(count):
            entry = int.from_bytes(self.image.blob[base + 4 * i:base + 4 * i + 4], "little", signed=True)
            if not start <= table + entry < end:
                raise Failure("jump table %#x entry %d leaves its function" % (table, i))
            out.append(table + entry - start)
        return out

    def is_function(self, va):
        try:
            return self.image.exact_fde(va)
        except Exception:
            return None

    def location(self, va):
        try:
            if va not in self.relative:
                return None
            path, line, column = self.image.location(va, self.relative)
            return (path, line, column) if path.endswith(".rs") and line and column else None
        except Exception:
            return None

    def equivalent(self, a, b, depth):
        """Why destinations a (original side) and b (twin side) are equivalent; raises Failure otherwise."""
        if a == b:
            return "same"
        key = (a, b)
        if key in self.memo:
            return self.memo[key]
        if depth > DEPTH:
            raise Failure("depth bound reached at %#x/%#x" % (a, b))
        self.memo[key] = "function (cycle)"
        fa, fb = self.is_function(a), self.is_function(b)
        if fa and fb:
            self.compare(fa, fb, depth + 1)
            self.functions.add(key)
            self.memo[key] = "function %d B" % (fa[1] - fa[0])
        elif a in self.relative and b in self.relative and self.location(a) and self.location(b):
            if self.location(a) != self.location(b):
                raise Failure("Locations differ: %#x %s, %#x %s" % (a, self.location(a), b, self.location(b)))
            self.memo[key] = "Location %s:%d:%d" % self.location(a)
        elif a in self.relative and b in self.relative:
            self.memo[key] = "slot -> " + self.equivalent(self.relative[a], self.relative[b], depth + 1)
        else:
            raise Failure("no equivalence for %#x and %#x" % (a, b))
        return self.memo[key]

    def compare(self, fa, fb, depth):
        (sa, ea), (sb, eb) = fa, fb
        if ea - sa != eb - sb:
            raise Failure("FDE sizes differ: %#x (%d) and %#x (%d)" % (sa, ea - sa, sb, eb - sb))
        xa, xb = self.fields(sa, ea), self.fields(sb, eb)
        if [f[:2] for f in xa] != [f[:2] for f in xb]:
            raise Failure("field layout differs between %#x and %#x" % (sa, sb))
        mask = {f[0] + i for f in xa for i in range(f[1])}
        ca, cb = self.code(sa, ea), self.code(sb, eb)
        diff = [i for i in range(len(ca)) if i not in mask and ca[i] != cb[i]]
        if diff:
            raise Failure("%#x and %#x differ outside fields at offsets %s" % (sa, sb, diff[:8]))
        for (offset, width, da, kind), (_, _, db, kind_b) in zip(xa, xb):
            if kind != kind_b:
                raise Failure("field +%d of %#x/%#x: %s against %s" % (offset, sa, sb, kind, kind_b))
            if kind.startswith("table:"):
                count = int(kind[6:])
                if self.table_offsets(da, count, sa, ea) != self.table_offsets(db, count, sb, eb):
                    raise Failure("jump tables %#x/%#x reach different function offsets" % (da, db))
                self.rows.append((sa, sb, offset, width, kind, da, db, "%d entries, same function offsets" % count))
                continue
            why = self.equivalent(da, db, depth)
            self.rows.append((sa, sb, offset, width, kind, da, db, why))


def hex_or_binary(path, offset, size):
    raw = (ROOT / path).read_bytes()
    if path.endswith(".hex"):
        raw = bytes.fromhex(raw.decode("ascii").strip())
    return raw[offset:offset + size]


def record(path, index):
    data = json.loads((ROOT / path).read_text())
    return data["records"][index]


def derive(image):
    check = Checker(image)
    lines = ["pair\tfield\twidth\tkind\toriginal_dest\ttwin_dest\tequivalence"]
    notes = []
    for pair in PAIRS:
        o, t, size = pair["original"], pair["twin"], pair["size"]
        fo, ft = image.exact_fde(o), image.exact_fde(t)
        if fo != (o, o + size) or ft != (t, t + size):
            raise Failure("%s: FDE extents %s, %s are not %d bytes" % (pair["name"], fo, ft, size))
        start = len(check.rows)
        check.compare(fo, ft, 0)
        top = [row for row in check.rows[start:] if row[0] == o and row[1] == t]
        mask = {row[2] + i for row in top for i in range(row[3])}
        for label, (path, offset) in (("twin", pair["source"]), ("original", pair["original_source"])):
            body = hex_or_binary(path, offset, size)
            target = check.code(t if label == "twin" else o, (t if label == "twin" else o) + size)
            diff = [i for i in range(size) if i not in mask and body[i] != target[i]]
            if len(body) != size or diff:
                raise Failure("%s: %s source body differs outside fields at %s" % (pair["name"], label, diff[:8]))
            raw = sum(1 for i in range(size) if body[i] == target[i])
            notes.append("%s %#x: registered source equal outside %d fields (%d B); %d/%d B raw-equal"
                         % (pair["name"], t if label == "twin" else o, len(top), len(mask), raw, size))
        for path, index, side in pair["records"]:
            rec = record(path, index)
            got = [(r["offset"], r["width"]) for r in rec["relocations"]]
            want = [(row[2], row[3]) for row in top]
            if got != want:
                raise Failure("%s: %s relocations %s differ from the derived fields %s" % (pair["name"], path, got, want))
            both = {row[2]: (row[5], row[6]) for row in top}
            dest = {offset: pair_[0 if side == "original" else 1] for offset, pair_ in both.items()}
            bound = [r for r in rec.get("bindings", []) + rec["relocations"] if "target" in r]
            for r in bound:
                if int(r["target"], 16) != dest[r["offset"]]:
                    raise Failure("%s: %s binds offset %d to %s, the target reaches %#x"
                                  % (pair["name"], path, r["offset"], r["target"], dest[r["offset"]]))
            referents = rec.get("referents", [])
            for offset, _, a, b in referents:
                if (a, b) != both[offset]:
                    raise Failure("%s: %s referent at %d is %#x/%#x" % (pair["name"], path, offset, a, b))
            notes.append("%s: %s record %d (%s): %d relocations at the derived offsets and widths; %d bound "
                         "targets and %d referent pairs equal to the derived destinations"
                         % (pair["name"], path.split("/")[2], index, side, len(got), len(bound), len(referents)))
    seen = set()
    for sa, sb, offset, width, kind, da, db, why in check.rows:
        if (sa, sb, offset) in seen:
            continue
        seen.add((sa, sb, offset))
        lines.append("%#x/%#x\t+%d\t%d\t%s\t%#x\t%#x\t%s" % (sa, sb, offset, width, kind, da, db, why))
    return "\n".join(lines) + "\n", notes, check


def retarget(image, start, end, offset, destination):
    """Bytes that make the field at start + offset reach destination (the field ends its instruction)."""
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    for insn in cs.disasm(Checker(image).code(start, end), start):
        if insn.address <= start + offset < insn.address + insn.size:
            if start + offset + 4 != insn.address + insn.size:
                raise Failure("control field +%d does not end its instruction" % offset)
            return (start + offset, (destination - insn.address - insn.size).to_bytes(4, "little", signed=True))
    raise Failure("control field +%d not found" % offset)


def controls(image):
    """Each corruption must make derive() fail."""
    rows = []
    table = image.offset(0x927EFC)
    entry = int.from_bytes(image.blob[table:table + 4], "little", signed=True)
    cases = (
        ("twin byte outside the fields", [(0x560FA10 + 0x40, bytes([image.blob[image.offset(0x560FA10 + 0x40)] ^ 1]))]),
        ("twin calls the drop copy for the wrapper", [retarget(image, 0x560FA10, 0x560FF75, 1208, 0x5630000)]),
        ("wrapper twin reads the registration slot", [retarget(image, 0x55FBB50, 0x55FBC6D, 167, 0x64E7F10)]),
        ("clone twin reads the memcpy slot for alloc", [retarget(image, 0x5659F70, 0x565A20F, 125, 0x64DF508)]),
        ("drop twin jump-table entry moved by one", [(0x927EFC, (entry + 1).to_bytes(4, "little", signed=True))]),
        ("twin Location line 196", [(0x64AA680 + 16, (196).to_bytes(4, "little"))]),
    )
    for name, patches in cases:
        blob = bytearray(image.blob)
        for va, data in patches:
            at = image.offset(va)
            blob[at:at + len(data)] = data
        try:
            derive(Image(bytes(blob)))
        except Failure as error:
            rows.append("control %s: rejected (%s)" % (name, error))
            continue
        raise Failure("control %s was not detected" % name)
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    text, notes, check = derive(image)
    if args.write:
        TABLE.write_text(text)
    elif TABLE.read_text() != text:
        raise Failure("pairs.tsv differs from the derived table")
    notes += controls(image)
    print("target %s" % SHA256)
    for note in notes:
        print(note)
    rows = text.splitlines()[1:]
    print("fields compared %d (%d same destination, %d equivalent); function pairs compared %d: %s"
          % (len(rows), sum(r.endswith("\tsame") for r in rows), sum(not r.endswith("\tsame") for r in rows),
             len(check.functions), ", ".join("%#x/%#x" % p for p in sorted(check.functions))))
    print("pairs.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL:", error)
        sys.exit(1)
