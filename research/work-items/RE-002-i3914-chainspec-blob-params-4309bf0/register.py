"""Register the chain-spec blob-parameter window 0x4309bf0 from records.json (run from the repository root).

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
record, code = str(p / "records.json"), str(p / "bodies.bin")
SHARD = "research/byte-windows/evm-i3914-chainspec-blob-params.json"
pins = {s: digest(Path(s).read_bytes()) for s in (record, code)}
doc = json.loads(Path(record).read_bytes())
r = doc["records"][0]
assert r["comparison"]["relocation_qualified"] and (r["start"], r["end"]) == (0x4309BF0, 0x4309F83)
assert digest(Path(code).read_bytes()[r["source_offset"]:r["source_offset"] + r["bytes"]]) == r["source_body_sha256"]
row = dict(
    id="node115-i3914-reth-chainspec-blob-params-4309bf0", component="evm", dependency="vendored-crates",
    target="node115", start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
    label="reth-chainspec fork ChainSpec::blob_params_at_timestamp: scheduled rows in reverse, then Osaka/Prague/Cancun timestamp forks",
    source_kind="independent model of private-fork code (reth-chainspec spec.rs)",
    source=dict(path=code, encoding="binary", offset=r["source_offset"], length=r["bytes"],
                body_sha256=r["source_body_sha256"]),
    boundary_basis="Complete #115 FDE extent (915 bytes, .eh_frame_hdr entry). "
                   "rustc 1.95.0 ThinLTO object, 6 relocation fields bound to #115 destinations.",
    evidence=record, relocations=dict(path=record, pointer=["records", 0, "relocations"]))
reg = load()
assert reg["targets"]["node115"]["sha256"] == r["target_sha256"]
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
    print("Verified chain-spec blob-parameter window 0x4309bf0")
