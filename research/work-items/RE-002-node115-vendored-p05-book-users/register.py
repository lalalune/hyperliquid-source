"""Write research/byte-windows/vendored-p05-book-users.json from records.json (run from the repository root)."""
from hashlib import sha256
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/vendored-p05-book-users.json"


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
            "id": f"node115-vendored-p05-book-users-{r['start']:x}",
            "label": f"serde_json 1.0.154 {r['role']} (one (User, BookUserState) row of the order book's user-state map), unmatched same-extent candidate, 1 byte differs outside relocations: stack offset of the drop on the end_seq error path (0x{r['start']:x})",
            "component": "orderbook",
            "dependency": "vendored-crates",
            "target": "node115",
            "start": r["start"],
            "end": r["end"],
            "target_body_sha256": r["sha256"],
            "source": {"path": f"{REL}/bodies.bin", "encoding": "binary", "offset": off, "length": size,
                       "body_sha256": sha256(body).hexdigest()},
            "source_kind": "Independent Rust 1.95.0 layout model (serde_json 1.0.154 generic code, RE-011 bridge2 JSON harness)",
            "boundary_basis": "Complete #115 FDE, STT_FUNC, callees: UserStateSerde reader (0x1ea4410 / 0x1f3ff10), From<UserStateSerde> (0x2399bb0 / 0x2399cf0), panic location constants",
            "evidence": f"{REL}/records.json",
            "relocations": {"path": f"{REL}/records.json", "pointer": ["models", r["model"], "fields"]},
        })
    return {"schema_version": 1, "windows": out}


def registered():
    """Reproduce the active comparisons with both original one-byte misses attached."""
    first = HERE.parent / "RE-002-node115-harness-rematch-01"
    batch = HERE.parent / "RE-002-node115-harness-rematch-07"
    sys.path.insert(0, str(first / "rematch"))
    try:
        import packet
    finally:
        sys.path.pop(0)
    doc = json.loads((batch / "census.json").read_bytes())
    packet.verify(batch, doc)
    prior = windows()
    updates = {w["id"]: w for w in packet.windows(batch, doc)}
    for i, old in enumerate(prior["windows"]):
        new = updates[old["id"]]
        for key in ("target", "start", "end", "target_body_sha256", "component", "dependency"):
            if old[key] != new[key]:
                raise ValueError(f"rematch changed {key} for {old['id']}")
        prior["windows"][i] = dict(new, prior_candidate=old)
    return prior


if __name__ == "__main__":
    text = json.dumps(registered(), indent=1) + "\n"
    if sys.argv[1:] == ["--write"]:
        SHARD.write_text(text, encoding="utf-8")
    elif SHARD.read_text(encoding="utf-8") != text:
        raise SystemExit("shard drift")
    print("shard ok")
