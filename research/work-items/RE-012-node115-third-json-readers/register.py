"""Add the windows of five readers with the shared registry tool."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE)]
from replay import SHA, digest, require
from vaults_registry_i3925 import load, upsert_windows

OWNERS = {0x5261d90: "node-runtime", 0x5265790: "consensus"}
LABELS = {0x5261d90: "JSON struct reader of GossipConfigInner", 0x5265790: "JSON struct reader of HeartbeatJailingConfig",
          0x525e6a0: "serde_json deserialize_seq of a BTreeSet<Ipv4Addr>",
          0x5257e30: "serde_json from_trait::<GossipConfigInner>"}
proof, code = json.loads((HERE / "records.json").read_bytes()), HERE / "bodies.bin"
require(proof["target_sha256"] == SHA, "target")
path = lambda p: str(p.relative_to(ROOT))
offsets, at = [], 0
for m in proof["models"]:
    offsets.append(at)
    at += len(m["body"])//2
registry = load()["windows"]
# Registered by another packet before this one.
OTHERS = {0x5257e30}
for r in proof["records"]:
    if r["start"] in OTHERS:
        continue
    start, body = r["start"], bytes.fromhex(proof["models"][r["model"]]["body"])
    component = OWNERS.get(start, "foundation")
    w = dict(id=f"node115-third-json-{start:x}", component=component, target="node115", start=start, end=r["end"],
             label=f"{LABELS.get(start, 'serde_json from_trait::<Option<MultiSigSigners>>')} ({start:#x})",
             target_body_sha256=r["sha256"],
             source=dict(path=path(code), encoding="binary", offset=offsets[r["model"]], length=len(body),
                         body_sha256=digest(body)),
             source_kind="Independent Rust 1.95.0 on vendored serde 1.0.229 and serde_json 1.0.154",
             boundary_basis="Complete #115 FDE and STT_FUNC, equal CFI and LSDA, callees and constants compared",
             evidence=path(HERE / "records.json"),
             relocations=dict(path=path(HERE / "records.json"), pointer=["models", r["model"], "fields"]))
    if component == "foundation":
        w["dependency"] = "vendored-crates"
    hits = [x for x in registry if x["target"] == "node115" and x["start"] < w["end"] and x["end"] > start]
    require(not hits or hits == [w], f"{start:#x} is registered")
    shard = "dep-vendored-crates-06" if component == "foundation" else f"fp-{component}"
    upsert_windows([w], shard=f"research/byte-windows/{shard}.json",
                   evidence={path(p): digest(p.read_bytes()) for p in (HERE / "records.json", code)})
print("registered", len(proof["records"]) - len(OTHERS), "windows")
