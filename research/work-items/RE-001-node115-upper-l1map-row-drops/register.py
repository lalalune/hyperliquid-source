"""Write the registry shard for the windows in records.json and pin the evidence digests.

  python3 -B research/work-items/RE-001-node115-upper-l1map-row-drops/register.py          check only
  python3 -B research/work-items/RE-001-node115-upper-l1map-row-drops/register.py --write  rewrite shard and digests
"""
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from packet_files import unchanged  # noqa: E402

ITEM = "research/work-items/RE-001-node115-upper-l1map-row-drops"
SHARD = "research/byte-windows/foundation-upper-l1map-row-drops.json"
LABEL = {
    "drop_in_place": "core (rustc 1.95.0 sysroot) drop_in_place for an L1Map of %d-byte rows whose values own nested heap data [stand-in types]",
    "from_iter_btree": "alloc (rustc 1.95.0 sysroot) Vec SpecFromIterNested::from_iter over a BTreeMap IntoIter of %d-byte L1Map rows [stand-in types]",
    "from_iter_ring": "alloc (rustc 1.95.0 sysroot) Vec SpecFromIterNested::from_iter over a VecDeque IntoIter of %d-byte L1Map rows [stand-in types]",
    "driftsort": "core (rustc 1.95.0 sysroot) slice::sort::stable::driftsort_main for %d-byte L1Map rows (sort_by closure of BTreeMap::from_iter) [stand-in types]",
    "btree_drop": "alloc (rustc 1.95.0 sysroot) BTreeMap Drop::drop for %d-byte L1Map rows [stand-in types]",
    "insert_entry": "alloc (rustc 1.95.0 sysroot) BTreeMap VacantEntry::insert_entry for %d-byte L1Map rows [stand-in types]",
    "insert_recursing": "alloc (rustc 1.95.0 sysroot) BTreeMap leaf edge Handle::insert_recursing (VacantEntry::insert_entry split closure) for %d-byte L1Map rows [stand-in types]",
}
CORE = {"drop_in_place", "driftsort"}


def family(f):
    s = f["symbol"]
    if f["kind"] == "drop_in_place":
        return "drop_in_place"
    if "21spec_from_iter_nested" in s:
        if "9vec_deque9into_iter8IntoIter" in s:
            return "from_iter_ring"
        if "5btree3map8IntoIter" in s:
            return "from_iter_btree"
        raise ValueError(s)
    if "8BTreeMap" in s and "4core3ops4drop4Drop4drop" in s and s.startswith("_RNvX"):
        return "btree_drop"
    for name, mark in (("driftsort", "14driftsort_main"), ("insert_recursing", "16insert_recursing"),
                       ("insert_entry", "12insert_entry")):
        if mark in s:
            return name
    raise ValueError(s)


def row_size(symbol):
    """Row (K, (V, [u64; k])) of the probes: K = Three (1 byte), Bytes<N> or u64; V = Vec<String> (24 bytes) or
    one to three L1Map<u64, u64> (32 bytes each; a repeated map is a back-reference); the row is padded to 8 bytes.

    A back-referenced array length cannot be followed, because records keep symbols without the probe crate hash;
    the only const that precedes the array length in these symbols is N of a Bytes key, so that is the length.
    """
    m = re.search(r"(6string6String|5L1Mapyy)E((?:B[0-9a-zA-Z]*_)*)Ay(j[0-9a-f]*_|B[0-9a-zA-Z]*_)", symbol)
    const = m[3]
    if const[0] == "B":
        const = re.search(r"Kj[0-9a-f]+_", symbol)[0][1:]
    maps = 1 + m[2].count("_")
    value = (24 if m[1] == "6string6String" else 32 * maps) + 8 * int(const[1:-1] or "0", 16)
    key = re.search(r"layouts5BytesKj([0-9a-f]+)_", symbol)
    if key:
        size = int(key[1], 16)
    elif "layouts5Three" in symbol:
        size = 1
    else:
        size = 8
    return (size + value + 7) // 8 * 8


def windows(root=Path(".")):
    report = json.loads((root / ITEM / "records.json").read_text())
    blob = (root / ITEM / "bodies.bin").read_bytes()
    out = []
    for i, r in enumerate(report["records"]):
        f = report["functions"][r["function"]]
        fam = family(f)
        crate = "rust-core" if fam in CORE else "rust-alloc"
        size = row_size(f["symbol"])
        code = blob[f["source_offset"]:f["source_offset"] + f["length"]]
        if not (hashlib.sha256(code).hexdigest() == r["source_body_sha256"]):
            raise AssertionError()
        out.append({"id": "node115-upper-l1map-rowdrop-%x" % r["start"], "label": LABEL[fam] % size + " (0x%x)" % r["start"],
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
    if not (unchanged(SHARD, shard.encode())):
        raise AssertionError("shard is stale")
    if not (SHARD in reg["shards"] and all(reg["evidence_sha256"].get(k) == v for k, v in digests.items())):
        raise AssertionError()
    print("windows", len(json.loads(shard)["windows"]), "shard ok")


if __name__ == "__main__":
    main()
