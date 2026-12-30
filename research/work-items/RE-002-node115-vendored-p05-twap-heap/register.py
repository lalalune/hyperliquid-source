"""Write research/byte-windows/vendored-p05-twap-heap.json from records.json (run from the repository root)."""
from hashlib import sha256
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/vendored-p05-twap-heap.json"


def windows():
    proof = json.loads((HERE / "records.json").read_bytes())
    bodies = (HERE / "bodies.bin").read_bytes()
    offsets, at = [], 0
    for m in proof["models"]:
        offsets.append(at)
        at += len(m["body"]) // 2
    out = []
    for r in proof["records"]:
        off, size = offsets[r["model"]], r["end"] - r["start"]
        body = bodies[off:off + size]
        out.append({
            "id": f"node115-vendored-p05-twap-heap-{r['start']:x}",
            "label": f"serde_json 1.0.154 {r['role']} (JSON reader of the TWAP heap of TwapTracker, 0x{r['start']:x})",
            "component": "orderbook",
            "dependency": "vendored-crates",
            "target": "node115",
            "start": r["start"],
            "end": r["end"],
            "target_body_sha256": r["sha256"],
            "source": {"path": f"{REL}/bodies.bin", "encoding": "binary", "offset": off, "length": size,
                       "body_sha256": sha256(body).hexdigest()},
            "source_kind": "Independent Rust 1.95.0 layout model (serde_json 1.0.154 generic code)",
            "boundary_basis": "Complete #115 FDE, STT_FUNC, callees 0x1f62ed0 (TwapHeapKey reader) and 0x24b96e0 (push), panic location constants",
            "evidence": f"{REL}/records.json",
            "relocations": {"path": f"{REL}/records.json", "pointer": ["models", r["model"], "fields"]},
        })
    return {"schema_version": 1, "windows": out}


if __name__ == "__main__":
    text = json.dumps(windows(), indent=1) + "\n"
    if sys.argv[1:] == ["--write"]:
        SHARD.write_text(text, encoding="utf-8")
    elif SHARD.read_text(encoding="utf-8") != text:
        raise SystemExit("shard drift")
    print("shard ok")
