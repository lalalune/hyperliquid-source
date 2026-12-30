"""Write this packet windows as a registry shard and pin its evidence. Refuses to overlap another registered window."""
import hashlib, json, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD = "research/byte-windows/serde-field-visitors-2.json"
index_path = ROOT / "research/byte-windows.json"
index = json.loads(index_path.read_text(encoding="utf-8"))
blob = (HERE / "bodies.bin").read_bytes()
rows = []
for i, (w, r) in enumerate(zip(json.loads((HERE / "windows.json").read_text(encoding="utf-8")), json.loads((HERE / "records.json").read_text(encoding="utf-8"))["records"])):
    size = w["end"] - w["start"]
    row = {"id": r["id"], "label": w["type"] + " field visitor " + w["function"] + " (" + hex(w["start"]) + ")",
           "component": w["component"], "target": "node115", "start": w["start"], "end": w["end"],
           "target_body_sha256": r["target_body_sha256"], "source_kind": "first-party clean-room rebuild",
           "boundary_basis": "Complete #115 .eh_frame FDE; rustc 1.95.0 unlinked build; every relocation bound in the target",
           "source": {"path": REL + "/bodies.bin", "encoding": "binary", "offset": r["source_offset"], "length": size,
                      "body_sha256": r["source_body_sha256"]},
           "evidence": REL + "/records.json",
           "relocations": {"path": REL + "/records.json", "pointer": ["records", i, "relocations"]}}
    if w["type"] == "BlockOverrides":
        row["dependency"] = "vendored-crates"
        row["source_kind"] = "clean-room rebuild of code derived in alloy-rpc-types-eth"
    rows.append(row)
(ROOT / SHARD).write_text(json.dumps({"schema_version": 1, "windows": rows}, separators=(",", ":")) + "\n", encoding="utf-8")
if SHARD not in index["shards"]:
    index["shards"].append(SHARD)
for name in ("bodies.bin", "records.json"):
    index["evidence_sha256"][REL + "/" + name] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
index_path.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
sys.exit(subprocess.run([sys.executable, "tools/byte_window_overlaps.py"], cwd=ROOT).returncode)
