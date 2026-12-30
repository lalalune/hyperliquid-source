"""Register the settled outcome comparisons via the shared shard writer."""
import hashlib
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = str(HERE.relative_to(ROOT))
SHARD = "research/byte-windows/fp-risk.json"
sys.path.insert(0, str(ROOT / "tools"))
import vaults_registry_i3925 as registry


def main():
    records = json.loads((HERE / "records.json").read_text(encoding="utf-8"))["records"]
    registered = registry.load()["windows"]
    windows = []
    for idx, rec in enumerate(records):
        if rec["start"] in (0x41a2f00, 0x419c310, 0x3c02f50, 0x3c04aa0):
            # The buffered writers and SideMap helpers already have complete windows.
            [existing] = [w for w in registered if w["target"] == "node115"
                          and w["start"] == rec["start"]]
            if (existing["end"] != rec["end"]
                    or existing["target_body_sha256"] != rec["target_body_sha256"]
                    or existing["source"]["body_sha256"] != rec["source_body_sha256"]):
                raise ValueError("previously registered comparison changed")
            print("confirmed existing", existing["id"])
            continue
        for w in registered:
            if w["target"] == "node115" and w["start"] < rec["end"] and rec["start"] < w["end"]:
                if w["id"] != rec["id"] or w["evidence"] != PACKET + "/records.json":
                    raise ValueError(f"overlap {w['id']}")
        windows.append({
            "id": rec["id"], "target": "node115", "component": "risk",
            "label": rec["label"], "start": rec["start"], "end": rec["end"],
            "target_body_sha256": rec["target_body_sha256"],
            "source_kind": "first-party clean-room rebuild",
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
    path = ROOT / SHARD
    formatted = path.read_text(encoding="utf-8").startswith("{\n")
    print("replaced, added", registry.upsert_windows(windows, shard=SHARD, evidence=evidence))
    if formatted:
        path.write_text(json.dumps(json.loads(path.read_text(encoding="utf-8")), indent=2) + "\n", encoding="utf-8")

    components = ROOT / "research/components.json"
    doc = json.loads(components.read_text(encoding="utf-8"))
    paths = next(c for c in doc["components"] if c["id"] == "risk")["implementation_paths"]
    crate = "src/node115-risk-settled-rmp"
    if crate not in paths:
        paths.append(crate)
        components.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
