"""Add the windows with the shared registry tool."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE)]
from replay import PLACES, SHA, digest, require
from vaults_registry_i3925 import load, upsert_windows

# Compared here, claimed by another lane. A window that a later packet took from these records follows them.
OTHERS = {0x472c910, 0x472f400, 0x50cee10, 0x50d0cc0}
proof, code = json.loads((HERE / "records.json").read_bytes()), HERE / "bodies.bin"
require(proof["target_sha256"] == SHA, "target")
path = lambda p: str(p.relative_to(ROOT))
roles = {start: role for start, _, role in PLACES}
offsets, at = [], 0
for m in proof["models"]:
    offsets.append(at)
    at += len(m["body"])//2
registry, count = load()["windows"], 0
for r in proof["records"]:
    start, body = r["start"], bytes.fromhex(proof["models"][r["model"]]["body"])
    if start in OTHERS:
        for w in registry:
            if (w["target"], w["start"], w.get("evidence")) == ("node115", start, path(HERE / "records.json")):
                require(w["source"]["body_sha256"] == digest(body), "body of another packet's window")
                w["source"]["offset"], w["relocations"]["pointer"][1] = offsets[r["model"]], r["model"]
                upsert_windows([w], shard="research/byte-windows/fp-action-wire.json",
                               evidence={path(p): digest(p.read_bytes()) for p in (HERE / "records.json", code)})
        continue
    entry = "serialize_entry" in roles[start]
    if entry:
        label = "rmp-serde serialize_entry of " + roles[start].split("<str, ")[1][:-1]
    elif "newtype_variant" in roles[start]:
        label = "serde tagged newtype variant of a title, compact JSON"
    elif "::serialize_field::" in roles[start]:
        label = "serde_json pretty " + roles[start].split(" as ")[1].replace(">::", " ", 1).replace("::", " ")
    elif start in range(0x46a0000, 0x46c8000) and "TaggedSerializer" not in roles[start]:
        label = f"{roles[start][1:].split()[0]} pretty JSON Serialize"
    elif "json" == proof["models"][r["model"]]["kind"]:
        label = f"{roles[start][1:].split()[0]} compact JSON Serialize, tagged"
    else:
        writer = "to_vec_named writer" if "FallibleWriter" in roles[start] else "owned Vec writer"
        label = f"{roles[start][1:].split()[0]} MessagePack Serialize, tagged, {writer}"
    w = dict(id=f"node115-vote-msgpack-{start:x}", component="foundation" if entry else "action-wire", target="node115",
             start=start, end=r["end"], label=f"{label} ({start:#x})", target_body_sha256=r["sha256"],
             source=dict(path=path(code), encoding="binary", offset=offsets[r["model"]], length=len(body),
                         body_sha256=digest(body)),
             source_kind="Independent Rust 1.95.0 on vendored serde 1.0.229, serde_json 1.0.154 and rmp-serde 1.3.0",
             boundary_basis=f"Complete #115 FDE and STT_FUNC, equal CFI{' and LSDA' if r['lsda'] else ''}, "
                            "callees and constants compared",
             evidence=path(HERE / "records.json"),
             relocations=dict(path=path(HERE / "records.json"), pointer=["models", r["model"], "fields"]))
    if entry:
        w["dependency"] = "vendored-crates"
    hits = [x for x in registry if x["target"] == "node115" and x["start"] < w["end"] and x["end"] > start]
    require(not hits or [x["id"] for x in hits] == [w["id"]], f"{start:#x} is registered")
    upsert_windows([w], shard="research/byte-windows/fp-action-wire.json",
                   evidence={path(p): digest(p.read_bytes()) for p in (HERE / "records.json", code)})
    count += 1
print("registered", count, "windows")
