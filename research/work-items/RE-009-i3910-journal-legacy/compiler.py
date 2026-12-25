#!/usr/bin/env python3
"""Recover actual ET_REL fields, data and unwind records without node input."""
from hashlib import sha256
from pathlib import Path
import json
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-i3910-journal-placement"))
from extract import Probe, canonical, one, require, u32


def data_object(probe, owner, ref, symbol):
    obj, sym = probe.lookup(owner, ref)
    raw = obj.contents(sym)
    reloc = obj.rela.get(sym["st_shndx"], [])
    if not reloc:
        return {"raw": raw.hex()}
    if len(raw) == 24 and len(reloc) == 1:
        pos, kind, off, target = reloc[0]
        require((pos, kind, raw[:8]) == (0, 1, bytes(8)), "Location")
        file_obj, name = probe.lookup(obj, target)
        n, line, column = struct.unpack_from("<QII", raw, 8)
        file = file_obj.contents(name)[off:off+n].decode()
        match = re.search(r"/(revm-bytecode|bitvec)-[0-9.]+(/src/.+)$", file)
        require(match and len(file) == n, "compiler crate path")
        return {"suffix": "".join(match.groups()), "line": line, "column": column}
    return probe.data(owner, ref, symbol)


def capture(folder):
    probe = Probe(folder)
    owner, sym = one(((obj, s) for obj in probe.objs for s in obj.syms if
                      s["st_info"]["type"] == "STT_FUNC" and isinstance(s["st_shndx"], int)
                      and "14analyze_legacy" in s.name), "REVM")
    i = sym["st_shndx"]
    raw = owner.contents(sym)
    section = owner.sections[i]
    require(sym["st_value"] == 0 and section.name == ".text." + sym.name
            and len(raw) == section.data_size, "complete rustc function")
    fields = []
    for off, kind, add, ref in owner.rela[i]:
        require(kind in (2, 4, 9) and add == -4 and u32(raw, off) == 0, "compiler field")
        name = canonical(owner.name(ref))
        row = dict(offset=off, width=4, kind=kind, addend=add, symbol=name)
        if kind == 2 or "VTABLE" in name:
            row["object"] = data_object(probe, owner, ref, sym.name)
        if kind == 4 and name != "_Unwind_Resume":
            row["helper"] = probe.template(owner, ref)
        fields.append(row)
    return raw, dict(sha256=sha256(raw).hexdigest(), function=sym.name, relocations=fields,
                     **owner.unwind(sym))


def main():
    root = Path(sys.argv[1])
    controls = {}
    old = Path("research/work-items/RE-002-node115-tokio-revm-legacy-probe/unlinked.bin").read_bytes()
    for label in ("original", "original-threshold", "guard", "guard-threshold"):
        body, record = capture(root / label)
        print(label, len(body), len(record["relocations"]), record["sha256"])
        if label != "guard-threshold":
            require(old == body, "unmodified prior baseline")
            controls[label] = record["sha256"]
    record["controls"] = controls
    (root / "unlinked.bin").write_bytes(body)
    (root / "compiler.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
