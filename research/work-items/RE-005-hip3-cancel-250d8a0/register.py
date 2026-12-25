"""Register the two serde specializations as dependencies."""
import json
from census import HERE, NEW, ROOT, digest
import sys
sys.path.insert(0, str(ROOT / "tools"))
from vaults_registry_i3925 import ROOT as TOOL_ROOT, load, upsert_windows

assert ROOT == TOOL_ROOT
if not __debug__:
    raise SystemExit("assertions required")
proof, code = HERE / "census.json", HERE / "bodies.bin"
pins = {str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in (proof, code)}
evidence = str(proof.relative_to(ROOT))
registry = load()
pending = {}
for i, r in enumerate(json.loads(proof.read_text())["records"]):
    va = r["start"]
    if va not in NEW:
        continue
    w = dict(id="node115-aw-hip3-cancel-%x" % va, target="node115", start=va, end=r["end"],
             component="action-wire", label=f"Buffered Hip3StarProxyOperation cancel {NEW[va]} error ({hex(va)})",
             target_body_sha256=r["target_body_sha256"], evidence=evidence,
             source=dict(path=str(code.relative_to(ROOT)), encoding="binary",
                         offset=r["source_offset"], body_sha256=r["source_body_sha256"]),
             source_kind="Rust 1.95.0 ThinLTO CancelAction and serde 1.0.229 ContentSerializer",
             boundary_basis="Complete node #115 .text FDE, same-length STT_FUNC, CFI checked including padding and LSDA where present. Caller, literal and field destinations checked.",
             relocations=dict(path=evidence, pointer=["records", i, "relocations"]))
    w["dependency"] = "vendored-crates"
    hits = [x for x in registry["windows"] if x["target"] == "node115"
            and x["start"] < w["end"] and x["end"] > va]
    assert not hits or hits == [w], (hex(va), hits)
    pending[va] = w
assert pending.keys() == NEW.keys()
upsert_windows(list(pending.values()), shard="research/byte-windows/dep-vendored-crates-06.json", evidence=pins)
