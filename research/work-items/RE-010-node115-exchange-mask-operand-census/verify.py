#!/usr/bin/env python3
"""RE-010 #3919: every masked relocation field of the exchange windows is a relocatable operand in the #115 decode.

The catalogue (tools/byte_progress.compare) accepts any recorded four-byte field of an allowed relocation kind as a
mask; it does not decode the target. This census does. For each exchange window with a relocation list, it decodes
the #115 bytes [start, end) with capstone and requires each recorded field to be one of:

* the rel32 of a call, jmp or jcc whose destination lies outside the window (not an in-function branch);
* the disp32 of a rip-relative memory operand (checked against the decoded displacement);
* the disp32 of an %fs memory operand, for kind 23 (TPOFF32);
* the imm32 of `mov reg, imm32`, for kind 22 with the named relaxation gottpoff-ie-le.

A relocation row that records a target must equal the decoded destination. census.tsv holds one row per window
(fields by form, recorded targets). --write regenerates it from the current registry; without it the windows the
table names are re-derived and must match (a window that has since left the registry or changed its extent or
relocation list is reported and skipped). Corruption controls move one field onto bytes of each rejected form.
The captured binary is not executed.
"""
import argparse
import json
import pathlib
import sys

from capstone import CS_ARCH_X86, CS_GRP_CALL, CS_GRP_JUMP, CS_MODE_64, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_FS, X86_REG_RIP

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
from x86_115 import SHA256, load_image  # noqa: E402

TABLE = HERE / "census.tsv"
COMPONENT = "exchange"
HEADER = "id\tstart\tbytes\tfields\trel32\trip\tfs\ttls\ttargets"


class Failure(Exception):
    pass


class Census:
    def __init__(self):
        self.image = load_image()
        self.cs = Cs(CS_ARCH_X86, CS_MODE_64)
        self.cs.detail = True
        self.cache = {}
        text = self.image.named[".text"]
        self.text = (text["address"], text["address"] + text["size"])

    def record(self, path, pointer):
        if path not in self.cache:
            self.cache[path] = json.loads((ROOT / path).read_text())
        node = self.cache[path]
        for key in pointer:
            node = node[key]
        return [node] if isinstance(node, dict) else node

    def operands(self, start, end):
        """Relocatable operand fields of [start, end): offset -> (form, destination or None)."""
        base = self.image.offset(start)
        code = bytes(self.image.blob[base:base + end - start])
        out, covered = {}, start
        for insn in self.cs.disasm(code, start):
            if insn.address != covered:
                break
            covered = insn.address + insn.size
            at = insn.address - start
            branch = insn.group(CS_GRP_JUMP) or insn.group(CS_GRP_CALL)
            for op in insn.operands:
                if branch and op.type == X86_OP_IMM and insn.imm_size == 4:
                    out[at + insn.imm_offset] = ("rel32" if not start <= op.imm < end else "internal", op.imm)
                elif op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    # capstone reports no disp_offset for some SSE forms; the disp32 then ends the instruction
                    # before any immediate, and must read back as the decoded displacement.
                    field = insn.disp_offset if insn.disp_size == 4 else insn.size - 4 - insn.imm_size
                    value = int.from_bytes(code[at + field:at + field + 4], "little", signed=True)
                    if value != op.mem.disp:
                        raise Failure("rip displacement not located at %#x" % insn.address)
                    out[at + field] = ("rip", insn.address + insn.size + op.mem.disp)
                elif op.type == X86_OP_MEM and op.mem.segment == X86_REG_FS and insn.disp_size == 4:
                    out[at + insn.disp_offset] = ("fs", None)
            if (insn.mnemonic == "mov" and insn.imm_size == 4 and len(insn.operands) == 2
                    and insn.operands[1].type == X86_OP_IMM):
                out.setdefault(at + insn.imm_offset, ("imm32", None))
        return out, covered

    def window(self, w, rows):
        """One census row for window w with relocation rows; raises Failure on a field of a rejected form."""
        start, end = w["start"], w["end"]
        if not self.text[0] <= start < end <= self.text[1]:
            raise Failure("%s lies outside .text" % w["id"])
        found, covered = self.operands(start, end)
        counts = dict(rel32=0, rip=0, fs=0, tls=0)
        targets = [0, 0]
        for row in rows:
            offset, kind = row["offset"], row.get("kind", row.get("type"))
            form, destination = found.get(offset, ("none", None))
            if offset >= covered - start:
                form = "beyond the decode"
            if form == "fs" and kind != 23:
                form = "fs without TPOFF32"
            if form == "imm32":
                form = "tls" if kind == 22 and row.get("relaxation") == "gottpoff-ie-le" else "plain imm32"
            if form not in counts or row.get("width", 4) != 4:
                raise Failure("%s +%d (kind %s): field is %s" % (w["id"], offset, kind, form))
            counts[form] += 1
            if "target" in row and destination is not None:
                want = int(row["target"], 16) if isinstance(row["target"], str) else row["target"]
                if want != destination:
                    raise Failure("%s +%d records target %#x, the bytes reach %#x" % (w["id"], offset, want,
                                                                                       destination))
                targets[0] += 1
        return "%s\t%#x\t%d\t%d\t%d\t%d\t%d\t%d\t%d" % (w["id"], start, end - start, len(rows), counts["rel32"],
                                                        counts["rip"], counts["fs"], counts["tls"], targets[0])

    def rows_of(self, w):
        return self.record(w["relocations"]["path"], w["relocations"]["pointer"])


def eligible(w):
    return (w.get("target") == "node115" and w.get("relocations") and w.get("mode") != "extent-mismatch"
            and w.get("kind") != "data")


def controls(census, windows):
    """Move one field of a real window onto each rejected form; each must fail."""
    out = []
    for w in windows:
        found, _ = census.operands(w["start"], w["end"])
        rows = census.rows_of(w)
        taken = {row["offset"] for row in rows}
        forms = {}
        for offset, (form, _) in sorted(found.items()):
            if offset not in taken:
                forms.setdefault(form, offset)
        base = next((row for row in rows if found.get(row["offset"], ("",))[0] in ("rel32", "rip")), None)
        if base is None:
            continue
        cases = [("shifted by one byte", base["offset"] + 1)]
        cases += [("on an in-function rel32", forms["internal"])] if "internal" in forms else []
        cases += [("on a plain imm32", forms["imm32"])] if "imm32" in forms else []
        if len(cases) < 3:
            continue
        for name, offset in cases:
            moved = [dict(row, offset=offset) if row is base else row for row in rows]
            try:
                census.window(w, moved)
            except Failure as error:
                out.append("control %s (%s +%d -> +%d): rejected: %s" % (name, w["id"], base["offset"], offset,
                                                                        error))
                continue
            raise Failure("control %s on %s was not detected" % (name, w["id"]))
        wrong = [dict(row, target="%#x" % (w["start"] + 1)) if row is base else row for row in rows]
        try:
            census.window(w, wrong)
        except Failure as error:
            out.append("control recorded target moved (%s +%d): rejected: %s" % (w["id"], base["offset"], error))
            return out
        raise Failure("control recorded target on %s was not detected" % w["id"])
    raise Failure("no window offers all control forms")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    census = Census()
    registry = byte_progress.load_registry(str(ROOT))
    by_id = {w["id"]: w for w in registry["windows"]}
    if args.write:
        ids = [w["id"] for w in registry["windows"] if w.get("component") == COMPONENT and eligible(w)]
        expected = None
    else:
        lines = TABLE.read_text().splitlines()
        if lines[0] != HEADER:
            raise Failure("census.tsv header changed")
        expected = {line.split("\t")[0]: line for line in lines[1:]}
        ids = list(expected)
    rows, skipped = [], []
    for wid in ids:
        w = by_id.get(wid)
        if w is None or not eligible(w):
            skipped.append("%s: no longer an eligible registry window" % wid)
            continue
        row = census.window(w, census.rows_of(w))
        if expected is not None and row != expected[wid]:
            old = expected[wid].split("\t")
            if old[1:3] != row.split("\t")[1:3] or old[3] != row.split("\t")[3]:
                skipped.append("%s: extent or relocation list changed since the census" % wid)
                continue
            raise Failure("%s: derived row %r differs from census.tsv %r" % (wid, row, expected[wid]))
        rows.append(row)
    if args.write:
        TABLE.write_text(HEADER + "\n" + "\n".join(rows) + "\n")
    print("target %s" % SHA256)
    cells = [line.split("\t") for line in rows]
    total = lambda i: sum(int(c[i]) for c in cells)  # noqa: E731
    print("windows %d (%d B), fields %d: rel32 leaving the window %d, rip-relative disp32 %d, %%fs disp32 %d, "
          "gottpoff-ie-le imm32 %d; recorded targets equal to the decoded destination %d"
          % (len(cells), total(2), total(3), total(4), total(5), total(6), total(7), total(8)))
    for line in skipped:
        print("skipped %s" % line)
    for line in controls(census, [by_id[c[0]] for c in cells]):
        print(line)
    print("census.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    try:
        main()
    except Failure as error:
        print("FAIL:", error)
        sys.exit(1)
