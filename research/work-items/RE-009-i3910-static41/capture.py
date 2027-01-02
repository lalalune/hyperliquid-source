"""Reduce an independently compiled bytes 1.11.1 object to the selected methods and relocations."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import argparse
import json
import sys

from elftools.elf.elffile import ELFFile
sys.path.insert(0, "tools")
from unwind_compare_115 import Object, require

HERE = Path(__file__).resolve().parent
NAMES = ("12static_clone", "13static_to_vec", "13static_to_mut", "16static_is_unique", "11static_drop")


def extract(raw):
    obj = Object(raw)
    elf = ELFFile(BytesIO(raw))
    secs = list(elf.iter_sections())
    syms = elf.get_section_by_name(".symtab")
    rel = {s["sh_info"]: list(s.iter_relocations()) for s in secs if s["sh_type"] == "SHT_RELA"}

    def dest(r):
        sym = syms.get_symbol(r["r_info_sym"])
        require(sym["st_value"] == 0, "nonzero symbol offset")
        return sym["st_shndx"]

    clones = [j for j, s in enumerate(secs) if s.name.startswith(".text._ZN5bytes5bytes12static_clone17h")]
    clone, = clones
    lea, = rel[clone]
    table = dest(lea)
    field = [lea[k] for k in ("r_offset", "r_info_type", "r_addend")]
    require(field == [22, 2, -4] and secs[table].name.startswith(".data.rel.ro."), "static reference")
    methods = [dest(r) for r in rel[table]]
    slots = [[r[k] for k in ("r_offset", "r_info_type", "r_addend")] for r in rel[table]]
    require(secs[table].data() == bytes(40) and slots == [[8*j, 1, 0] for j in range(5)]
            and methods[0] == clone, "typed method array")
    records = []
    for index, expected in zip(methods, NAMES, strict=True):
        s = secs[index]
        require(s.name.startswith(".text._ZN5bytes5bytes" + expected + "17h"), "method order")
        body, masked = obj.body(index, 0, s["sh_size"])
        row = dict(index=index, name=s.name, length=len(body), body_sha256=sha256(body).hexdigest())
        if expected in ("12static_clone", "16static_is_unique", "11static_drop"):
            frame = obj.frame(index, 0)
            require(frame["range"] == len(body) and frame["personality"] is None and
                    frame["lsda"] is None and frame["types"] is None and frame["sites"] is None,
                    "leaf CFI")
            require(masked == (((22, 4),) if index == clone else ()), "complete text fields")
            row.update(code=body.hex(), cfa=frame["cfa"].hex(), cie=frame["cie"].hex())
        records.append(row)
    return dict(object_sha256=sha256(raw).hexdigest(), field=field, table=secs[table].name,
                contents=secs[table].data().hex(), slots=slots, methods=records)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("object", type=Path)
    ap.add_argument("--export", type=Path)
    args = ap.parse_args()
    raw = args.object.read_bytes()
    result = extract(raw)
    print("object", result["object_sha256"])
    print("five typed callbacks", [r["length"] for r in result["methods"]])
    blob = (json.dumps(result, sort_keys=True, indent=2) + "\n").encode()
    if args.export:
        args.export.write_bytes(blob)
    else:
        require((HERE / "compiler.json").read_bytes() == blob, "compiler capture")
    print("compiler", sha256(blob).hexdigest())
