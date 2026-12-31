#!/usr/bin/env python3
"""Register the six rmp-serde collect_seq<BTreeSet<H160>> windows (idempotent).

rmp-serde and primitive-types generic code (published crates), so the windows are attributed to
foundation / vendored-crates:rmp-serde, not vaults credit, although two of the rel32 callers sit inside registered
vaults windows (0x293c870, 0x4e0e590). Run from the repository root:
    python3 research/work-items/RE-001-i3925-vaults-btreeset-collect-seq/register.py
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = "research/work-items/RE-001-i3925-vaults-btreeset-collect-seq"
SHARD = "research/byte-windows/dep-vendored-crates-06.json"
sys.path.insert(0, str(ROOT / "tools"))
import vaults_registry_i3925 as vreg  # noqa: E402


def window(record, index):
    return {
        "id": record["id"],
        "label": "rmp-serde (1.3.0) collect_seq<BTreeSet<H160>> owned Vec<u8> struct-map serializer " + record["start_va"],
        "component": "foundation", "target": "node115",
        "dependency": "vendored-crates", "dependency_identity": "vendored-crates:rmp-serde",
        "start": record["start"], "end": record["end"],
        "target_body_sha256": record["target_body_sha256"],
        "source": {"path": PACKET + "/bodies.bin", "encoding": "binary", "offset": record["body_offset"],
                   "length": record["size"], "body_sha256": record["body_sha256"]},
        "source_kind": "published-crate rebuild",
        "boundary_basis": ("Complete node #115 .text FDE matched by a rustc 1.95.0 ThinLTO rmp-serde 1.3.0 rebuild; "
                           "relocation-qualified; callees next/end masked-equal to rebuilt bodies, write_array_len "
                           "(1 insn polarity) and write_str (reserve inlined) differ and are not claimed; four FDEs are "
                           "twins with all relocation destinations equal to a claimed copy (Refs #3925)"),
        "evidence": PACKET + "/records.json",
        "relocations": {"path": PACKET + "/records.json", "pointer": ["records", index, "relocations"]},
    }


def main():
    records = json.loads((ROOT / PACKET / "records.json").read_text())["records"]
    registered = vreg.load()["windows"]
    todo = [window(r, i) for i, r in enumerate(records)
            if not any(w["id"] != r["id"] and w["start"] < r["end"] and r["start"] < w["end"] for w in registered)]
    evidence = {PACKET + "/" + n: hashlib.sha256((ROOT / PACKET / n).read_bytes()).hexdigest()
                for n in ("records.json", "bodies.bin")}
    replaced, added = vreg.upsert_windows(todo, shard=SHARD, evidence=evidence)
    print(len(todo), "unclaimed of", len(records), "records:", added, "added,", replaced, "replaced", flush=True)


if __name__ == "__main__":
    main()
