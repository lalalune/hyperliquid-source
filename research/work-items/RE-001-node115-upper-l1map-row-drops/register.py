"""Write the registry shard for the windows in records.json and pin the evidence digests.

  python3 -B research/work-items/RE-001-node115-upper-l1map-row-drops/register.py          check only
  python3 -B research/work-items/RE-001-node115-upper-l1map-row-drops/register.py --write  rewrite shard and digests
"""
import hashlib
import json
import re
import sys
from pathlib import Path

ITEM = "research/work-items/RE-001-node115-upper-l1map-row-drops"
SHARD = "research/byte-windows/foundation-upper-l1map-row-drops.json"
LABEL = {
    "drop_in_place": "core (rustc 1.95.0 sysroot) drop_in_place for an L1Map of %d-byte rows whose values own nested heap data [stand-in types]",
    "spec_from_iter": "alloc (rustc 1.95.0 sysroot) Vec SpecFromIterNested::from_iter over a BTreeMap IntoIter of %d-byte L1Map rows [stand-in types]",
    "driftsort": "core (rustc 1.95.0 sysroot) slice::sort::stable::driftsort_main for %d-byte L1Map rows (sort_by closure of BTreeMap::from_iter) [stand-in types]",
}


def row_size(symbol):
    """Row (Three, (V, [u64; k])): V = Vec<String> (24 bytes) or L1Map<u64, u64> (32 bytes), padded to 8."""
    m = re.search(r"(6string6String|5L1Mapyy)EAyj([0-9a-f]*)_", symbol)
    return 8 * (int(m[2] or "0", 16) + (4 if m[1] == "6string6String" else 5))


def windows(root=Path(".")):
    report = json.loads((root / ITEM / "records.json").read_text())
    blob = (root / ITEM / "bodies.bin").read_bytes()
    out = []
    for i, r in enumerate(report["records"]):
        f = report["functions"][r["function"]]
        family = f["kind"] if f["kind"] == "drop_in_place" else ("driftsort" if "driftsort" in f["symbol"] else "spec_from_iter")
        crate = "rust-alloc" if family == "spec_from_iter" else "rust-core"
        size = row_size(f["symbol"])
        code = blob[f["source_offset"]:f["source_offset"] + f["length"]]
        assert hashlib.sha256(code).hexdigest() == r["source_body_sha256"]
        out.append({"id": "node115-upper-l1map-rowdrop-%x" % r["start"], "label": LABEL[family] % size + " (0x%x)" % r["start"],
                    "component": "foundation", "dependency": crate, "target": "node115",
                    "start": r["start"], "end": r["end"], "target_body_sha256": r["target_body_sha256"],
                    "source": {"path": ITEM + "/bodies.bin", "encoding": "binary", "offset": f["source_offset"],
                               "length": f["length"], "body_sha256": r["source_body_sha256"]},
                    "source_kind": "sysroot-crate rebuild",
                    "boundary_basis": "Complete upper-half .eh_frame FDE equals the Rust 1.95.0 ThinLTO function of the row-drops probe outside its relocation fields; exception tables and referenced constants are equal and every operand resolves consistently",
                    "evidence": ITEM + "/records.json",
                    "relocations": {"path": ITEM + "/records.json", "pointer": ["records", i, "relocations"]}})
    return out


def main():
    shard = json.dumps({"schema_version": 1, "windows": windows()}, separators=(",", ":"), ensure_ascii=False) + "\n"
    digests = {ITEM + "/records.json": hashlib.sha256(Path(ITEM, "records.json").read_bytes()).hexdigest(),
               ITEM + "/bodies.bin": hashlib.sha256(Path(ITEM, "bodies.bin").read_bytes()).hexdigest()}
    if "--write" in sys.argv:
        Path(SHARD).write_text(shard)
        reg = json.loads(Path("research/byte-windows.json").read_text())
        if SHARD not in reg["shards"]:
            reg["shards"].append(SHARD)
        reg["evidence_sha256"].update(digests)
        Path("research/byte-windows.json").write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=False) + "\n")
    reg = json.loads(Path("research/byte-windows.json").read_text())
    assert Path(SHARD).read_text() == shard, "shard is stale"
    assert SHARD in reg["shards"] and all(reg["evidence_sha256"].get(k) == v for k, v in digests.items())
    print("windows", len(json.loads(shard)["windows"]), "shard ok")


if __name__ == "__main__":
    main()
