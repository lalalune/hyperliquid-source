"""Write research/byte-windows/vendored-p05-ust-row-first.json from records.json (run from the repository root)."""
from hashlib import sha256
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/vendored-p05-ust-row-first.json"


LABEL = {
    0x1dcfff0: "serde_json 1.0.154 SeqAccess::next_element_seed of (User, UserState), Exchange Locus.ust entry, first reader band (0x1dcfff0)",
    0x1dd2b70: "serde_json 1.0.154 SeqAccess::next_element_seed of (User, EvmUserState), first reader band, value reader 0x1f16c30 (0x1dd2b70)",
    0x1e7f640: "unmatched same-extent candidate: Exchange Locus.ust UserState JSON reader, first reader band, eight stack displacement differences (0x1e7f640)",
}


# 0x1e7f640 is registered as a matched body by RE-010-node115-user-state-json
# (research/byte-windows/re-010-node115-user-state-json.json); a window may be registered once.
SUPERSEDED = (0x1e7f640,)


def windows():
    proof = json.loads((HERE / "records.json").read_bytes())
    bodies = (HERE / "bodies.bin").read_bytes()
    offsets, at = [], 0
    for m in proof["models"]:
        offsets.append(at)
        at += len(m["body"]) // 2
    out = []
    for r in proof["records"]:
        if r["start"] in SUPERSEDED:
            continue
        off, size = offsets[r["model"]], r["end"] - r["start"]
        body = bodies[off:off + size]
        out.append({
            "id": f"node115-vendored-p05-ust-row-first-{r['start']:x}",
            "label": LABEL[r["start"]],
            "component": "foundation" if r["start"] == 0x1dd2b70 else "exchange",
            **({"dependency": "vendored-crates"} if r["start"] in (0x1dcfff0, 0x1dd2b70) else {}),
            "target": "node115",
            "start": r["start"],
            "end": r["end"],
            "target_body_sha256": r["sha256"],
            "source": {"path": f"{REL}/bodies.bin", "encoding": "binary", "offset": off, "length": size,
                       "body_sha256": sha256(body).hexdigest()},
            "source_kind": "Rust 1.95.0 ThinLTO serde_json 1.0.154, RE-002 JSON struct reader harness in first mode, time parser stand-in",
            "boundary_basis": "Complete #115 FDE and STT_FUNC; 0x1dcfff0 calls 0x1e7f640 at 0x1dd0293; 0x1dd2b70 calls 0x1f16c30; panic location constants",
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
