#!/usr/bin/env python3
# MIT. Write the byte-window shard for this packet from records.json and pin its evidence digests.
import hashlib, json, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
REL = PACKET.relative_to(ROOT).as_posix()
SHARD = "research/byte-windows/pretty-u64-f64-element.json"
BASIS = ("Complete #115 .eh_frame FDE equals the Rust 1.95.0 ThinLTO function outside its relocation fields; "
         "every relocation field resolves to the referenced #115 function, GOT slot, Location or literal")


def rows(doc):
    out = []
    for i, r in enumerate(doc["records"]):
        out.append({"id": r["id"], "label": r["label"], "component": r["component"], "dependency": r["dependency"], "target": "node115",
                    "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
                    "source": {"path": REL + "/body.bin", "encoding": "binary", "offset": r["source_offset"],
                               "length": r["end"] - r["start"], "body_sha256": r["source_body_sha256"]},
                    "source_kind": "published-crate rebuild", "boundary_basis": BASIS,
                    "evidence": REL + "/records.json",
                    "relocations": {"path": REL + "/records.json", "pointer": ["records", i, "relocations"]}})
    return out


def main():
    doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
    (ROOT / SHARD).write_text(json.dumps({"schema_version": 1, "windows": rows(doc)}, separators=(",", ":")) + "\n", encoding="utf-8")
    reg = ROOT / "research/byte-windows.json"
    d = json.loads(reg.read_text(encoding="utf-8"))
    if SHARD not in d["shards"]:
        d["shards"].append(SHARD)
    for name in ("body.bin", "records.json"):
        d["evidence_sha256"][REL + "/" + name] = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
    reg.write_text(json.dumps(d, separators=(",", ":")) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
