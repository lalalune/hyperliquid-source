#!/usr/bin/env python3
"""Re-derive which #115 Exchange and Locus fields may be absent from a state file.

Static: the target is only read, never executed.

1. Authenticate the target and the three serde message templates:
   `missing field `..``, `duplicate field `..`` and `invalid length .., expected ..`.
2. Find every rip-relative reference to the first two in .text, group them by
   FDE and bind each site to the field name stored just before it (lea of the
   name, then the length immediate). A map reader is an FDE whose duplicate
   sites name exactly the 59 Exchange or 16 Locus fields; its missing sites are
   the fields it rejects when absent.
3. Find the out-of-line `invalid_length` functions (the FDEs that reference the
   third template) and every direct call to them. Bind each call to its index
   (`esi`) and to the &str in `rdx`, whose relocated pointer names the record
   (`struct Exchange with 59 elements` / `struct Locus with 16 elements`).
   A sequence reader rejects exactly the indices it passes.
4. All copies of a reader must agree, and the Rust tables
   `EXCHANGE_ABSENT`/`LOCUS_ABSENT` in src/node115-abci must equal them.
5. Four mutation controls must each be caught.

Writes nothing unless --write is given (then records.tsv is regenerated);
otherwise the committed records.tsv must equal the derived rows.
"""
import hashlib
import pathlib
import re
import struct
import sys

import capstone
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

ROOT = pathlib.Path(__file__).resolve().parents[3]
HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MISSING, DUPLICATE, INVALID_LENGTH = 0x4325C4, 0x43351A, 0x44A7FF
TEMPLATES = {
    MISSING: b"\x0fmissing field `\xc0\x01`\x00",
    DUPLICATE: b"\x11duplicate field `\xc0\x01`\x00",
    INVALID_LENGTH: b"\x0finvalid length \xc0\x0b, expected \xc0\x00",
}
EXPECTING = {b"struct Exchange with 59 elements": "Exchange", b"struct Locus with 16 elements": "Locus"}
READER = ROOT / "src/node115-abci/src/state/state_file.rs"
RECORDS = HERE / "records.tsv"

MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


class Fail(Exception):
    pass


def need(cond, what):
    if not cond:
        raise Fail(what)


def rust_tables():
    src = READER.read_text()

    def strings(name):
        body = re.search(r"pub const %s: \[&str; \d+\] = \[(.*?)\];" % name, src, re.S).group(1)
        return re.findall(r'"([^"]+)"', body)

    def rules(name):
        body = re.search(r"pub const %s: \[Absent; \d+\] = \[(.*?)\];" % name, src, re.S).group(1)
        body = re.sub(r"//[^\n]*", "", body)
        return re.findall(r"\b([ROD])\b", body)

    return {"Exchange": (strings("EXCHANGE_FIELDS"), rules("EXCHANGE_ABSENT")),
            "Locus": (strings("LOCUS_FIELDS"), rules("LOCUS_ABSENT"))}


def rip_target(ins, k=1):
    op = ins.operands[k]
    if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP and op.mem.index == 0:
        return ins.address + ins.size + op.mem.disp
    return None


def analyse(blob):
    image = x86_115.Image(blob)
    text = image.named[".text"]
    lo, hi = text["address"], text["address"] + text["size"]
    body = blob[text["offset"]:text["offset"] + text["size"]]

    def read(va, n):
        at = image.offset(va)
        return bytes(blob[at:at + n])

    for va, want in TEMPLATES.items():
        need(read(va, len(want)) == want, "template bytes at %#x" % va)

    def code(start, end):
        return list(MD.disasm(read(start, end - start), start))

    # rip-relative lea references, grouped by FDE.
    refs = {}
    for m in re.finditer(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]", body):
        va = lo + m.start()
        target = va + 7 + struct.unpack_from("<i", body, m.start() + 3)[0]
        if target in TEMPLATES:
            try:
                fde = image.fde(va)
            except x86_115.EvidenceError:
                continue
            refs.setdefault(target, set()).add(fde)

    # 2. map readers
    maps = {}
    for fde in sorted(refs.get(MISSING, set()) | refs.get(DUPLICATE, set())):
        ins = code(*fde)
        sites = []
        for i, x in enumerate(ins):
            if x.mnemonic != "lea" or rip_target(x) not in (MISSING, DUPLICATE):
                continue
            kind = "missing" if rip_target(x) == MISSING else "duplicate"
            name = None
            for j in range(i - 1, max(-1, i - 25), -1):
                y = ins[j]
                t = rip_target(y) if y.mnemonic == "lea" else None
                if t is None:
                    continue
                if t in TEMPLATES:
                    break
                if lo <= t < hi:  # the Display function pointer
                    continue
                for z in ins[j + 1:i]:
                    if (z.mnemonic == "mov" and z.operands[0].type == X86_OP_MEM and z.operands[0].size == 8
                            and z.operands[1].type == X86_OP_IMM):
                        name = (y.address, t, read(t, z.operands[1].imm).decode("ascii", "replace"))
                        break
                break
            sites.append((kind, x.address, name))
        maps[fde] = sites

    # 3. sequence readers
    helpers = sorted(refs.get(INVALID_LENGTH, set()))
    need(len(helpers) == 11, "invalid_length helpers: %d" % len(helpers))
    entries = {start for start, _ in helpers}
    callers = {}
    for m in re.finditer(rb"\xe8", body):
        if m.start() + 5 > len(body):
            break
        va = lo + m.start()
        if va + 5 + struct.unpack_from("<i", body, m.start() + 1)[0] in entries:
            try:
                fde = image.fde(va)
            except x86_115.EvidenceError:
                continue
            callers.setdefault(fde, set()).add(va)
    relative = image.relative()

    def expected(ins):
        """Record named by a `lea reg, [rip+X]` whose X is a &str static."""
        slot = rip_target(ins) if ins.mnemonic == "lea" else None
        if slot not in relative:
            return None
        size = struct.unpack_from("<Q", blob, image.offset(slot) + 8)[0]
        return EXPECTING.get(read(relative[slot], size))

    seqs = {}
    for fde, calls in callers.items():
        if len(calls) < 10:
            continue
        ins = code(*fde)
        at = {x.address: k for k, x in enumerate(ins)}
        rows, reached = [], set()
        # An index setup: `mov esi/edi, imm` or `xor esi/edi, esi/edi`, then a
        # straight path (unconditional jumps followed, as in tail-merged
        # calls) to a helper call that does not write the register again.
        for k, x in enumerate(ins):
            reg = x.op_str.split(", ")[0] if x.mnemonic in ("mov", "xor") else None
            if reg not in ("esi", "edi"):
                continue
            if x.mnemonic == "xor" and x.op_str != "%s, %s" % (reg, reg):
                continue
            if x.mnemonic == "mov" and x.operands[1].type != X86_OP_IMM:
                continue
            index = 0 if x.mnemonic == "xor" else x.operands[1].imm
            # rmp-style helper: (out, len=esi, &str=rdx); boxed: (len=edi, &str=rsi)
            data = "rdx" if reg == "esi" else "rsi"
            record = None
            for y in ins[max(0, k - 6):k]:
                if y.mnemonic == "lea" and y.op_str.startswith(data + ","):
                    record = expected(y)
            j, steps, call = k + 1, 0, None
            while j < len(ins) and steps < 12:
                y = ins[j]
                steps += 1
                if y.mnemonic == "call":
                    call = y.address if y.address in calls else None
                    break
                if y.mnemonic == "jmp" and y.operands[0].type == X86_OP_IMM and y.operands[0].imm in at:
                    j = at[y.operands[0].imm]
                    continue
                if y.mnemonic.startswith("j") or y.mnemonic.startswith("ret"):
                    break
                dst = y.op_str.split(", ")[0]
                if dst in (reg, "r" + reg[1:], reg[1:] + "l"):
                    break
                if y.mnemonic == "lea" and dst == data:
                    record = expected(y)
                j += 1
            if call is not None:
                rows.append((x.address, call, index, record))
                reached.add(call)
        seqs[fde] = (rows, calls - reached)
    return maps, seqs, helpers


def derive(blob, tables):
    maps, seqs, helpers = analyse(blob)
    out = []
    result = {}
    for record, (names, rules) in tables.items():
        need(len(names) == len(rules), "%s table length" % record)
        copies = []
        for fde, sites in sorted(maps.items()):
            dup = [s[2][2] for s in sites if s[0] == "duplicate" and s[2]]
            if sorted(dup) != sorted(names):
                continue
            need(all(s[2] for s in sites), "%s reader %#x: unbound site" % (record, fde[0]))
            miss = [s[2][2] for s in sites if s[0] == "missing"]
            need(len(set(miss)) == len(miss) and set(miss) <= set(names), "%s reader %#x missing names" % (record, fde[0]))
            copies.append((fde, frozenset(miss)))
            for kind, va, (lea, string, name) in sites:
                out.append("map\t%s\t%#x\t%s\t%#x\t%#x\t%s" % (record, fde[0], kind, va, string, name))
        need(len(copies) == 5, "%s map readers: %d" % (record, len(copies)))
        need(len({m for _, m in copies}) == 1, "%s map readers disagree" % record)
        rejected = {names[i] for i, r in enumerate(rules) if r == "R"}
        need(copies[0][1] == rejected, "%s: Rust Rejected set differs from the missing-field sites" % record)

        seq_copies = []
        for fde, (rows, unreached) in sorted(seqs.items()):
            tagged = [r for r in rows if r[3] == record]
            if not tagged:
                continue
            need(not unreached and len(tagged) == len(rows),
                 "%s sequence reader %#x: unbound call" % (record, fde[0]))
            idx = [r[2] for r in rows]
            need(len(set(idx)) == len(idx), "%s sequence reader %#x repeats an index" % (record, fde[0]))
            seq_copies.append((fde, frozenset(idx)))
            for va, call, index, _ in rows:
                out.append("seq\t%s\t%#x\tinvalid_length\t%#x\t%#x\t%d" % (record, fde[0], va, call, index))
        need(len(seq_copies) >= 5, "%s sequence readers: %d" % (record, len(seq_copies)))
        need(len({s for _, s in seq_copies}) == 1, "%s sequence readers disagree" % record)
        not_default = {i for i, r in enumerate(rules) if r != "D"}
        need(seq_copies[0][1] == not_default, "%s: Rust non-Defaulted set differs from the invalid_length indices" % record)
        result[record] = dict(map_readers=[c[0] for c in copies], seq_readers=[c[0] for c in seq_copies],
                              rejected=len(rejected), map_only=rules.count("O"), defaulted=rules.count("D"))
    return result, out, helpers


def patch(blob, va, old, new, image):
    at = image.offset(va)
    need(bytes(blob[at:at + len(old)]) == old, "control anchor %#x" % va)
    blob[at:at + len(new)] = new


def main():
    blob = (x86_115.BINARY).read_bytes()
    need(hashlib.sha256(blob).hexdigest() == SHA256, "target digest")
    tables = rust_tables()
    result, rows, helpers = derive(blob, tables)
    for record, r in result.items():
        print("%s: %d map readers %s, %d sequence readers %s; Rejected %d, MapOnly %d, Defaulted %d" % (
            record, len(r["map_readers"]), ",".join("%#x" % s for s, _ in r["map_readers"]),
            len(r["seq_readers"]), ",".join("%#x" % s for s, _ in r["seq_readers"]),
            r["rejected"], r["map_only"], r["defaulted"]))
    print("invalid_length helpers: " + ",".join("%#x" % s for s, _ in helpers))
    text = "kind\trecord\treader\tsite\tva\tname_va_or_call\tfield_or_index\n" + "\n".join(rows) + "\n"
    if "--write" in sys.argv:
        RECORDS.write_text(text)
    need(RECORDS.read_text() == text, "records.tsv differs from the derived rows")
    print("records.tsv: %d rows match" % len(rows))

    image = x86_115.Image(blob)
    caught = 0
    # a. one Rust rule flipped (perp_dexs Rejected -> Defaulted)
    names, rules = tables["Exchange"]
    bad = dict(tables, Exchange=(names, ["D" if i == 1 else r for i, r in enumerate(rules)]))
    controls = [("Rust rule perp_dexs R->D", blob, bad)]
    # b. one name length in the 0x2fd7260 missing site for perp_dexs (9 -> 8)
    b = bytearray(blob)
    patch(b, 0x2FDA8B3, bytes.fromhex("48c78424183b000009000000"), bytes.fromhex("48c78424183b000008000000"), image)
    controls.append(("name length at 0x2fda8b3", bytes(b), tables))
    # c. one invalid_length index in 0x2fe66b0 (0x38 -> 0x37)
    b = bytearray(blob)
    site = 0x2FE9701 - 5
    patch(b, site, b"\xbe\x38\x00\x00\x00", b"\xbe\x37\x00\x00\x00", image)
    controls.append(("seq index at %#x" % site, bytes(b), tables))
    # d. a missing-field site pointed at the duplicate template
    b = bytearray(blob)
    at = image.offset(0x2FDA8DE)
    disp = struct.unpack_from("<i", b, at + 3)[0]
    struct.pack_into("<i", b, at + 3, disp + (DUPLICATE - MISSING))
    controls.append(("missing lea 0x2fda8de -> duplicate", bytes(b), tables))
    for label, data, tabs in controls:
        try:
            derive(data, tabs)
            print("control NOT caught: " + label)
        except Fail as e:
            caught += 1
            print("control caught: %s (%s)" % (label, e))
    need(caught == len(controls), "controls caught %d/%d" % (caught, len(controls)))
    print("OK")


if __name__ == "__main__":
    try:
        main()
    except Fail as e:
        print("FAIL: %s" % e)
        sys.exit(1)
