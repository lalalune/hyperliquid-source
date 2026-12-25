#!/usr/bin/env python3
"""Collect disjoint source-backed anchors from the existing #115 byte registry.

Usage at repository root: python3 -B research/work-items/RE-009-i3910-writer-match/registry.py
"""
import json
from pathlib import Path


IDS = {
    "dep-native-libraries-01": {
        "rocksdb_writebatch_create": "vendor-5d34a00",
        "rocksdb_writebatch_put": "vendor-5d34a50",
        "rocksdb_writebatch_destroy": "vendor-5d3a910",
    },
    "dep-native-libraries-02": {"malloc": "native-w3-tls-0315", "sdallocx": "native-w3-tls-0320"},
    "dep-rust-alloc-01": {"handle_error": "std-141e264", "concat": "rsc-5b3df10"},
    "dep-rust-std": {"clock": "std-5c842e0"},
    "dep-rust-core-02": {"io_drop": "w20-unattributed-b-57e1970"},
    "dep-vendored-crates-01": {
        "Utc::now": "thinlto-1629690",
        "write_uint": "zforks-w4-vendored-crates-57d00b0",
    },
    "dep-vendored-crates-05": {"itoa": "json-bytes-number-50fc010"},
    "fp-storage": {
        "pair": "storage-archive-lookup-writer-5b57740",
        "forward": "storage-archive-forward-5b57860",
        "DB::write": "storage-archive-forward-58287c0",
        "entry_a": "storage-tracker-entry-51eb7f0",
        "entry_b": "storage-tracker-entry-51ebd90",
    },
    "fp-foundation": {
        "pair_line": "fp-tuple-line-writer-50e32a0",
        "uint_line": "fp-tuple-line-writer-50dfa20",
        "json_place": "re001-place-serialize-5b57620",
    },
    "fde-twins-foundation": {"vecs_drop": "fde-twin-57d8780"},
    None: {"journal_a": "fp-abci-latency-record-4e3ab60",
           "journal_b": "fp-abci-latency-record-4e3c1e0"},
}


def main():
    assert __debug__
    top = Path("research/byte-windows.json")
    result = {}
    for shard, want in IDS.items():
        path = top.with_suffix("") / f"{shard}.json" if shard else top
        doc = json.loads(path.read_text())
        for role, ident in want.items():
            row, = [w for w in doc["windows"] if w["id"] == "node115-" + ident]
            assert row["target"] == "node115"
            assert row["end"] <= 0x57c49f0 or row["start"] >= 0x57c58cf
            result[role] = {k: row[k] for k in ("id", "label", "evidence", "target_body_sha256")}
            result[role].update(start=hex(row["start"]), size=row["end"] - row["start"],
                                source_sha256=row["source"]["body_sha256"], registry=str(path))
    print(json.dumps(result, sort_keys=True, indent=1))


if __name__ == "__main__":
    main()
