"""Which instructions, prefix combinations and unusual encodings occur in the code of node #115.

Every executable byte is decoded in a straight line with capstone: the function extents of .eh_frame and the gaps between
them, which hold padding and hand-written assembly without unwind records. Legacy prefixes are read from the bytes.
The scripts under tools/ carry many small decoders and emulators; this says which forms they can meet at all.

census.py            compare with census.json
census.py --write    write census.json
Static only: the binary is read as data and never run.
"""
import collections
import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import capstone  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

NODE = ROOT / "artifacts/node/115/hl-node"
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PREFIX = {0x66: "66", 0x67: "67", 0xF0: "lock", 0xF2: "f2", 0xF3: "f3", 0x2E: "cs", 0x36: "ss", 0x3E: "ds", 0x26: "es", 0x64: "fs", 0x65: "gs"}
LOCKABLE = {"add", "adc", "and", "btc", "btr", "bts", "cmpxchg", "cmpxchg8b", "cmpxchg16b", "dec", "inc", "neg", "not", "or", "sbb", "sub", "xor",
            "xadd", "xchg"}
NO_MODRM = {*range(0x6C, 0x70), *range(0xA0, 0xA8), *range(0xAA, 0xB0), 0xD7}  # string instructions, absolute moves, xlat
MMX = re.compile(r"(?<![xyz])mm[0-7]")
DECODER = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def near_branch(op):
    return op[0] in (0xE8, 0xE9, 0xEB) or 0x70 <= op[0] <= 0x7F or 0xE0 <= op[0] <= 0xE3 or op[0] == 0x0F and 0x80 <= op[1] <= 0x8F


def forms(raw, name, text):
    """(set of legacy prefixes, names of the unusual encodings this instruction has)"""
    at = 0
    while raw[at] in PREFIX:
        at += 1
    legacy, rex = raw[:at], raw[at] if 0x40 <= raw[at] <= 0x4F else 0
    op = raw[at + bool(rex):]
    kinds, found = {PREFIX[b] for b in legacy}, []
    if {"f2", "f3"} <= kinds:
        found.append("both f2 and f3")
    if "66" in kinds and near_branch(op):
        found.append("66 near branch, " + ("with rex.w" if rex & 8 else "no rex.w"))
    if "66" in kinds and kinds & {"f2", "f3"}:
        found.append("66 with f2 or f3")
    if "lock" in kinds and (name.split()[-1] not in LOCKABLE or "[" not in text.split(",")[0]):
        found.append("lock without a lockable memory destination")
    if "67" in kinds:
        found.append("67")
    if len(legacy) != len(set(legacy)) and not name.endswith("nop"):
        found.append("repeated prefix")
    return kinds, found


def operand_forms(raw, name, text):
    """names of the unusual encodings of this instruction's memory operand"""
    at = 0
    while raw[at] in PREFIX:
        at += 1
    rex = raw[at] if 0x40 <= raw[at] <= 0x4F else 0
    at += bool(rex)
    base_bit = rex & 1
    if raw[at] == 0xC5:
        at += 2
    elif raw[at] in (0xC4, 0x62):
        base_bit, at = not raw[at + 1] & 0x20, at + (3 if raw[at] == 0xC4 else 4)
    elif raw[at] == 0x0F:
        at += 2 if raw[at + 1] in (0x38, 0x3A) else 1
    elif raw[at] in NO_MODRM:
        return []
    mod, rm = raw[at + 1] >> 6, raw[at + 1] & 7
    if mod == 0 and rm == 5 and base_bit:
        return ["rip-relative operand with rex.b"]
    if mod == 2 and not name.endswith("nop"):
        at += 2 + (rm == 4)
        if -128 <= int.from_bytes(raw[at:at + 4], "little", signed=True) < 128:
            return ["displacement of four bytes that fits in one"]
    return []


class Census:
    def __init__(self):
        self.names, self.masked, self.prefix_sets, self.shifts = (collections.Counter() for _ in range(4))
        self.forms, self.undecoded, self.longest, self.padding, self.assembly = {}, [], 0, 0, 0

    def add(self, start, code, gap=False):
        at = 0
        while at < len(code):
            for address, size, name, text in DECODER.disasm_lite(code[at:], start + at):
                at = address + size - start
                if gap and (name == "int3" or name.endswith("nop")):
                    self.padding += size
                    continue
                self.assembly += size if gap else 0
                self.names[name] += 1
                self.longest = max(self.longest, size)
                if "{k" in text:
                    self.masked[name] += 1
                raw = code[at - size:at]
                unusual = operand_forms(raw, name, text) if "[" in text else []
                if name == "xchg" and raw[-1] == 0x90 and size < 4 and raw[-2] & 0xF1 == 0x41:
                    unusual.append("90 with rex.b")
                if "mm" in text and MMX.search(text):
                    unusual.append("mmx register")
                if raw[0] in PREFIX:
                    kinds, found = forms(raw, name, text)
                    self.prefix_sets[" ".join(sorted(kinds))] += 1
                    unusual += found
                for form in unusual:
                    self.forms.setdefault(form, []).append((address, name))
                if name in ("shld", "shrd"):
                    self.shifts[name + (" cl" if text.endswith("cl") else " " + str(int(text.rsplit(", ", 1)[1], 0)))] += 1
            if at < len(code):
                self.undecoded.append(start + at)
                at += 1


def report(data):
    secs, census, extents, covered = sections(data), Census(), 0, 0
    executable = [s for s in secs if s["type"] == 1 and s["flags"] & 4]
    records = sorted({(r["start"], r["end"]) for r in eh_frame_records(data, secs)[1]})
    for section in executable:
        low, high, shift = section["address"], section["address"] + section["size"], section["offset"] - section["address"]
        reach = low
        for start, end in records:
            if low <= start and end <= high:
                extents += 1
                if start > reach:
                    census.add(reach, data[reach + shift:start + shift], gap=True)
                start = max(start, reach)  # some extents of hand-written code overlap
                if start < end:
                    census.add(start, data[start + shift:end + shift])
                    covered, reach = covered + end - start, end
        census.add(reach, data[reach + shift:high + shift], gap=True)
    return {"target_sha256": SHA256, "capstone": ".".join(map(str, capstone.cs_version()[:2])),
            "executable_bytes": sum(s["size"] for s in executable), "extents": extents, "extent_bytes": covered,
            "gap_padding_bytes": census.padding, "gap_code_bytes": census.assembly,
            "undecoded_bytes": len(census.undecoded), "undecoded_at": [hex(a) for a in census.undecoded],
            "instructions": sum(census.names.values()), "longest_instruction": census.longest,
            "prefix_sets": dict(sorted(census.prefix_sets.items())),
            "unusual_forms": {form: {"count": len(at), "names": sorted({n for _, n in at}), "first": [hex(a) for a, _ in at[:5]]}
                              for form, at in sorted(census.forms.items())},
            "sections_ending_in_a_call_or_jump": [s["name"] for s in executable if data[s["offset"] + s["size"] - 5] in (0xE8, 0xE9)],
            "double_shift_counts": dict(sorted(census.shifts.items(), key=lambda t: (t[0][:4], t[0][5:].zfill(3)))),
            "masked": dict(sorted(census.masked.items())), "names": dict(sorted(census.names.items()))}


def main():
    data = NODE.read_bytes()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise SystemExit("another node binary")
    text = json.dumps(report(data), indent=1) + "\n"
    if "--write" in sys.argv[1:]:
        (HERE / "census.json").write_text(text, encoding="utf-8")
    elif (HERE / "census.json").read_text(encoding="utf-8") != text:
        raise SystemExit("census.json differs")
    print("census.json holds")


if __name__ == "__main__":
    main()
