"""Add the window of the struct variant reader with the shared registry tool."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE)]
from replay import SHA, digest, require
from vaults_registry_i3925 import load, upsert_windows

OWNERS = {0x3fa23f0: "action-wire", 0x408c260: "staking", 0x4050b60: "staking"}
LABELS = {0x3fa23f0: "JSON struct variant reader of SetUsdcEvmContract::Link", 0x408c260: "JSON struct reader of Staking",
          0x4050b60: "JSON struct reader of ActionTracker",
          0x289ae20: "JSON reader of QuorumStatus<DestinationAndUsd>", 0x3678c30: "JSON reader of QuorumStatus<DestinationAndUsd>",
          0x289b1a0: "JSON reader of QuorumStatus<UserAndUsd>", 0x36784f0: "JSON reader of QuorumStatus<UserAndUsd>"}
proof, code = json.loads((HERE / "records.json").read_bytes()), HERE / "bodies.bin"
require(proof["target_sha256"] == SHA, "target")
path = lambda p: str(p.relative_to(ROOT))
offsets, at = [], 0
for m in proof["models"]:
    offsets.append(at)
    at += len(m["body"])//2
# Registered by other packets before this one, or reserved by another worker.
OTHERS = {0x4013a70, 0x289ae20, 0x3678c30, 0x289b1a0, 0x36784f0, 0x408c260, 0x4050b60}
registry = load()["windows"]
for r in proof["records"]:
    if r["start"] in OTHERS:
        continue
    start, body = r["start"], bytes.fromhex(proof["models"][r["model"]]["body"])
    component = OWNERS.get(start, "bridge")
    w = dict(id=f"node115-json-state-{start:x}", component=component, target="node115", start=start, end=r["end"],
             label=f"{LABELS[start]} ({start:#x})",
             target_body_sha256=r["sha256"],
             source=dict(path=path(code), encoding="binary", offset=offsets[r["model"]], length=len(body),
                         body_sha256=digest(body)),
             source_kind="Independent Rust 1.95.0 on vendored serde 1.0.229 and serde_json 1.0.154",
             boundary_basis="Complete #115 FDE and STT_FUNC, equal CFI and LSDA, callees and constants compared",
             evidence=path(HERE / "records.json"),
             relocations=dict(path=path(HERE / "records.json"), pointer=["models", r["model"], "fields"]))
    hits = [x for x in registry if x["target"] == "node115" and x["start"] < w["end"] and x["end"] > start]
    require(not hits or hits == [w], f"{start:#x} is registered")
    upsert_windows([w], shard=f"research/byte-windows/fp-{component}.json",
                   evidence={path(p): digest(p.read_bytes()) for p in (HERE / "records.json", code)})
print("registered", len(proof["records"]) - len(OTHERS), "windows")
