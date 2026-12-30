"""Register the block-start tip window 0x5483f50 from records.json (run from the repository root).

  register.py           check that the registry already holds exactly this window and pins
  register.py --apply   create the shard, list it in the index and upsert the window
"""
import json
from pathlib import Path
import sys

sys.path.insert(0, "tools")
from byte_progress import digest  # noqa: E402
from vaults_registry_i3925 import INDEX, load, upsert_windows  # noqa: E402

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
record, code = str(p / "records.json"), str(p / "body.bin")
SHARD = "research/byte-windows/l1-shared-i3914-block-start-tip.json"
pins = {s: digest(Path(s).read_bytes()) for s in (record, code)}
doc = json.loads(Path(record).read_bytes())
f = doc["functions"]["step_block2"]
start, end = 0x5483F50, 0x5484663
assert f["comparison"]["relocation_qualified"] and (f["fde"]["start"], f["fde"]["end"]) == (start, end)
assert digest(Path(code).read_bytes()[f["body_offset"]:f["body_offset"] + end - start]) == f["source_body_sha256"]
row = dict(
    id="node115-i3914-l1-shared-block-start-tip-5483f50", component="l1-shared", target="node115",
    start=start, end=end, target_body_sha256=f["target_body_sha256"],
    label="Block start with tip store (height and time at +0x1310), simulated panic and timed begin_block work (simulate_panic.rs:10)",
    source_kind="first-party reconstruction, rustc 1.95.0 cargo release (ThinLTO, overflow checks) with vendored chrono 0.4.38; "
                "one compiler_fence (no instruction) is a build device that separates the tip stores",
    source=dict(path=code, encoding="binary", offset=f["body_offset"], length=end - start,
                body_sha256=f["source_body_sha256"]),
    boundary_basis="Complete .eh_frame .text FDE 0x5483f50..0x5484663; " + str(len(f["relocations"])) + " relocation fields with checked destinations",
    evidence=record, relocations=dict(path=record, pointer=["functions", "step_block2", "relocations"]))
reg = load()
assert reg["targets"]["node115"]["sha256"] == doc["target_sha256"]
existing = [w for w in reg["windows"] if w["target"] == "node115" and w["start"] < row["end"] and row["start"] < w["end"]]
assert existing in ([], [row]), existing
if sys.argv[1:] == ["--apply"]:
    shard = Path(SHARD)
    if not shard.exists():
        shard.write_text(json.dumps(dict(schema_version=1, windows=[]), separators=(",", ":")) + "\n", encoding="utf-8")
    idx = json.loads(Path(INDEX).read_text(encoding="utf-8"))
    if SHARD not in idx["shards"]:
        idx["shards"].append(SHARD)
        Path(INDEX).write_text(json.dumps(idx, separators=(",", ":"), ensure_ascii=False) + "\n", encoding="utf-8")
    upsert_windows([row], shard=SHARD, evidence=pins)
else:
    assert not sys.argv[1:]
    assert all(reg["evidence_sha256"].get(k) == v for k, v in pins.items()), "evidence pins"
    assert existing == [row], "window not registered"
    print("Verified block-start tip window 0x5483f50")
