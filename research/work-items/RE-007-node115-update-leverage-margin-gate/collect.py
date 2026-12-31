#!/usr/bin/env python3
"""Regenerate records.json for RE-007-node115-update-leverage-margin-gate.

Static only: reads the pinned node #115 ELF, its unwind table, RELATIVE
relocations, .rodata bytes and Capstone decodes. No target code is executed
or emulated. Run from the repository root:

    python3 research/work-items/RE-007-node115-update-leverage-margin-gate/collect.py
"""
import hashlib
import importlib.util
import json
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET = ROOT / "artifacts/node/115/hl-node"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ANCHORS = load("anchors_115_update_leverage", HERE / "anchors.py")
sys.path.insert(0, str(ROOT / "tools"))
import elf_index as ELF_TOOL  # noqa: E402  (repository tool, pinned in MANIFEST.sha256)
import fde_extents as FDE_TOOL  # noqa: E402


class Image:
    """Read-only view of the pinned ELF (or an in-memory corrupted copy)."""

    def __init__(self, data):
        self.data = data
        self.sections = ELF_TOOL.sections(bytes(data))

    def offset(self, va):
        for s in self.sections:
            if s["type"] != 8 and s["address"] and s["address"] <= va < s["address"] + s["size"]:
                return s["offset"] + va - s["address"]
        raise ValueError(f"unmapped VA {va:#x}")

    def get(self, va, size):
        start = self.offset(va)
        return bytes(self.data[start:start + size])

    def relative_relocations(self):
        rela = next(s for s in self.sections if s["name"] == ".rela.dyn")
        out = {}
        for i in range(rela["size"] // 24):
            off, info, addend = struct.unpack_from("<QQq", self.data, rela["offset"] + 24 * i)
            if info & 0xFFFFFFFF == 8:
                out[off] = addend
        return out

    def fde_map(self):
        _, ordered, _ = FDE_TOOL.fde_extents(bytes(self.data))
        return {f["start"]: f["end"] for f in ordered}


def decoder():
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = False
    return md


def decode_fde(image, md, start, end):
    rows = list(md.disasm(image.get(start, end - start), start))
    total = sum(r.size for r in rows)
    return rows, total == end - start


def rip_target(row):
    text = row.op_str
    if "rip" not in text:
        return None
    import re
    m = re.search(r"rip ([+-]) (0x[0-9a-f]+)", text)
    if not m:
        return None
    disp = int(m.group(2), 16) * (1 if m.group(1) == "+" else -1)
    return row.address + row.size + disp


def display_case(image, md, fde, tag):
    table = ANCHORS.DISPLAY_TABLE
    rel = struct.unpack("<i", image.get(table + 4 * tag, 4))[0]
    case = table + rel
    rows, _ = decode_fde(image, md, *fde)
    index = {r.address: i for i, r in enumerate(rows)}
    if case not in index:
        return {"case": case, "boundary": False}
    string = length = None
    template = False
    for r in rows[index[case]:index[case] + 16]:
        target = rip_target(r)
        if r.mnemonic == "lea" and target is not None and r.op_str.startswith(("rsi", "rdx")):
            string = target
            template = r.op_str.startswith("rdx")
        if r.mnemonic == "mov" and r.op_str.startswith("edx, 0x"):
            length = int(r.op_str.split(",")[1], 16)
        if r.mnemonic in ("ret", "jmp") and string is not None:
            break
    return {"case": case, "boundary": True, "string": string,
            "length": None if template else length, "template": template}


def collect(image):
    md = decoder()
    fdes = image.fde_map()
    relocs = image.relative_relocations()
    out = {"fdes": [], "anchors": [], "slots": [], "strings": [], "display": [], "arithmetic": {}}
    decoded = {}
    for name, (start, end) in ANCHORS.FDES.items():
        rows, complete = decode_fde(image, md, start, end)
        decoded[name] = rows
        out["fdes"].append({"name": name, "start": hex(start), "end": hex(end),
                            "unwind_end": hex(fdes[start]) if start in fdes else None,
                            "size": end - start, "linear_decode_complete": complete,
                            "instructions": len(rows)})
    for claim, va, note in ANCHORS.ANCHORS:
        owner = next(n for n, (s, e) in ANCHORS.FDES.items() if s <= va < e)
        row = next((r for r in decoded[owner] if r.address == va), None)
        entry = {"claim": claim, "va": hex(va), "fde": owner, "note": note}
        if row is None:
            entry["boundary"] = False
        else:
            entry.update(boundary=True, hex=row.bytes.hex(), asm=f"{row.mnemonic} {row.op_str}".strip())
            target = rip_target(row)
            if target is not None:
                entry["rip_target"] = hex(target)
                if target in relocs:
                    entry["slot_target"] = hex(relocs[target])
        out["anchors"].append(entry)
    for slot, target, note in ANCHORS.SLOTS:
        out["slots"].append({"slot": hex(slot), "expected": hex(target),
                             "observed": hex(relocs[slot]) if slot in relocs else None, "note": note})
    for va, text in ANCHORS.STRINGS:
        raw = image.get(va, len(text.encode()))
        out["strings"].append({"va": hex(va), "text": text, "observed": raw.decode("utf-8", "replace")})
    fde = ANCHORS.FDES["error_display"]
    for tag, (case, string, length) in sorted(ANCHORS.DISPLAY.items()):
        seen = display_case(image, md, fde, tag)
        out["display"].append({"tag": tag, "expected_case": hex(case), "expected_string": hex(string),
                               "expected_length": length, "observed_case": hex(seen["case"]),
                               "observed_string": hex(seen["string"]) if seen.get("string") is not None else None,
                               "observed_length": seen.get("length"), "template": seen.get("template")})
    # Unsigned division by 10000 through the observed magic and shift (Granlund-Montgomery bound).
    magic, shift, divisor = 0x346DC5D63886594B, 64 + 11, 10000
    product = magic * divisor
    out["arithmetic"]["div10000"] = {
        "magic": hex(magic), "total_shift": shift,
        "exact_for_all_u64": (1 << shift) <= product <= (1 << shift) + (1 << (shift - 64)),
    }
    out["arithmetic"]["notional_query_limit"] = hex(0x7FFFFFFFFFFFFFFE)
    return out


def main():
    data = TARGET.read_bytes()
    if hashlib.sha256(data).hexdigest() != PIN:
        sys.exit("target digest mismatch")
    image = Image(bytearray(data))
    records = {
        "packet": "RE-007-node115-update-leverage-margin-gate",
        "target": {"path": "artifacts/node/115/hl-node", "sha256": PIN, "size": len(data)},
        "tools": {"python": sys.version.split()[0], "capstone": capstone.__version__},
    }
    records.update(collect(image))
    (HERE / "records.json").write_text(json.dumps(records, indent=1, sort_keys=True) + "\n")
    bad = [a for a in records["anchors"] if not a.get("boundary")]
    bad += [s for s in records["slots"] if s["observed"] != s["expected"]]
    bad += [s for s in records["strings"] if s["observed"] != s["text"]]
    bad += [d for d in records["display"] if d["observed_case"] != d["expected_case"]
            or d["observed_string"] != d["expected_string"] or d["observed_length"] != d["expected_length"]]
    bad += [f for f in records["fdes"] if f["unwind_end"] != f["end"] or not f["linear_decode_complete"]]
    print(json.dumps({"anchors": len(records["anchors"]), "problems": bad}, indent=1, sort_keys=True))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
