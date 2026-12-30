"""Register the question book dependency comparisons via the shared shard writer."""
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = str(HERE.relative_to(ROOT))
SHARD = "research/byte-windows/dep-vendored-crates-06.json"
sys.path.insert(0, str(ROOT / "tools"))
import vaults_registry_i3925 as registry


def main():
    records = json.loads((HERE / "records.json").read_text(encoding="utf-8"))["records"]
    registered = registry.load()["windows"]
    windows = []
    for idx, rec in enumerate(records):
        # The direct pair is already covered by RE-002-i3929-rmp-seq-layouts.
        if rec["start"] in (0x417c7e0, 0x4175b60):
            continue
        for w in registered:
            if w["target"] == "node115" and w["start"] < rec["end"] and rec["start"] < w["end"]:
                if w["id"] != rec["id"] or w["evidence"] != PACKET + "/records.json":
                    raise ValueError(f"overlap {w['id']}")
        windows.append({
            "id": rec["id"], "target": "node115", "component": "risk",
            "dependency": "vendored-crates", "dependency_identity": "vendored-crates:rmp-serde",
            "label": rec["label"], "start": rec["start"], "end": rec["end"],
            "target_body_sha256": rec["target_body_sha256"],
            "source_kind": "published-crate rebuild",
            "evidence": PACKET + "/records.json",
            "source": {
                "path": PACKET + "/bodies.bin", "encoding": "binary",
                "offset": rec["source_offset"], "length": rec["body_length"],
                "body_sha256": rec["source_body_sha256"],
            },
            "relocations": {"path": PACKET + "/records.json", "pointer": ["records", idx, "relocations"]},
            "boundary_basis": "Complete #115 .eh_frame FDE and rustc 1.95.0 ThinLTO function, equal outside RELA.",
        })
    evidence = {PACKET + "/" + name: hashlib.sha256((HERE / name).read_bytes()).hexdigest()
                for name in ("records.json", "bodies.bin")}
    print("replaced, added", registry.upsert_windows(windows, shard=SHARD, evidence=evidence))


if __name__ == "__main__":
    main()
