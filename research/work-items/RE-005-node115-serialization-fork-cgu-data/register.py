"""Write the data-window shard for this packet and pin its evidence in research/data-windows.json.

Rerunnable: on a registry conflict take the main version of research/data-windows.json and run again.
"""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD = "research/data-windows/serialization-fork-cgu-data.json"
LABELS = {
    0x46A86C: "bincode_fork CGU .rodata: 18-cell jump table of <&DecodeError as Debug>::fmt and 41 variant/field name literals",
    0x46AA30: "bincode_fork CGU .rodata: 13 u64 lengths of the IntegerType variant names (U8 .. Isize, Reserved)",
    0x6403148: "bincode_fork CGU .data.rel.ro: 12 &dyn Debug vtables (two of u64, ten of &T) used by the fork error formatters",
    0x64032C8: "bincode_fork CGU .data.rel.ro: &dyn Debug vtable of std::io::Error (drop 0x1609960, fmt 0x5ca5610)",
    0x64032E8: "bincode_fork CGU .data.rel.ro: &dyn Debug vtable of u32 and the 13 IntegerType variant-name pointers",
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def main():
    doc = json.loads((HERE / "windows.json").read_text(encoding="utf-8"))
    blob = (HERE / "data.bin").read_bytes()
    rows = []
    for i, w in enumerate(doc["windows"]):
        start = int(w["start"], 16)
        body = blob[w["source_offset"]:w["source_offset"] + w["size"]]
        row = dict(id="node115-serialization-fork-cgu-data-%x" % start, target="node115", component="serialization")
        if w["dependency"]:
            row["dependency"] = w["dependency"]
        row.update(label=LABELS[start], section=w["section"], address=start, size=w["size"],
                   target_body_sha256=w["sha256"],
                   source=dict(path=REL + "/data.bin", encoding="binary", offset=w["source_offset"],
                               length=w["size"], body_sha256=sha(body)),
                   source_kind="rustc 1.95.0 bincode-fork CGU data sections (facts of RE-005 cgu-reloc-placements); "
                               "jump-table cells at the #115 function VA, RELATIVE addends from #115 .rela.dyn",
                   boundary_basis="Complete contiguous relocatable input sections of the fork CGU object",
                   evidence=REL + "/windows.json",
                   relocations=dict(path=REL + "/windows.json", pointer=["windows", i, "relocations"])
                   if w["relocations"] else None)
        rows.append(row)
    (ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=[], data_windows=rows),
                                         separators=(",", ":")) + "\n", encoding="utf-8")
    reg_path = ROOT / "research/data-windows.json"
    reg = json.loads(reg_path.read_text(encoding="utf-8"))
    for name in ("data.bin", "windows.json"):
        reg["evidence_sha256"][REL + "/" + name] = sha((HERE / name).read_bytes())
    if SHARD not in reg["shards"]:
        reg["shards"].append(SHARD)
    reg_path.write_text(json.dumps(reg, indent=2) + "\n", encoding="utf-8")
    print("registered", len(rows), "data windows,", sum(r["size"] for r in rows), "bytes")


if __name__ == "__main__":
    main()
