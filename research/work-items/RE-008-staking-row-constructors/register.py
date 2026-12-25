"""Replace the earlier unequal extents in their original foundation shard (0x2d9e2f0 only while it is still unequal)."""
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_windows_io import replace_windows


def register():
    doc = json.loads((ROOT / "research/byte-windows.json").read_bytes())
    shard = "research/byte-windows/fp-foundation.json"
    assert shard in doc["shards"]
    old = json.loads((ROOT / shard).read_bytes())["windows"]
    pins = doc["evidence_sha256"]
    path = HERE.relative_to(ROOT).as_posix()
    src, ev = path + "/bodies.bin", path + "/census.json"
    data = (ROOT / src).read_bytes()
    report = json.loads((ROOT / ev).read_bytes())
    assert report["sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    assert [r["start"] for r in report["records"]] == [0x2d9e2f0, 0x2da69a0]
    replacements = {}
    for i, r in enumerate(report["records"]):
        a = r["start"]
        w, = [w for w in old if w["start"] == a]
        if a == 0x2d9e2f0 and w["evidence"] == "research/work-items/RE-001-node115-m-foundation-a/evidence.json":
            continue  # another packet replaced this extent first with an equal-length body; keep it
        assert w["id"] == f"node115-staking-sorted-rows-{a:x}" and w["component"] == "foundation"
        assert w["target"] == "node115" and w["end"] == r["end"]
        assert w["target_body_sha256"] == r["placed_sha256"] == r["target_body_sha256"]
        if w["evidence"] != ev:
            assert w["evidence"] == "research/work-items/RE-008-staking-sorted-rows/census.json"
            assert w.pop("comparison_mode") == "extent-mismatch"
            assert w["source"]["body_sha256"] == r["baseline_sha256"]
        offset, length = r["source_offset"], r["end"]-a
        assert length == r["source_length"] and sha256(data[offset:offset+length]).hexdigest() == r["source_body_sha256"]
        w.update(source=dict(path=src, encoding="binary", offset=offset, length=length,
                             body_sha256=r["source_body_sha256"]), evidence=ev,
                 boundary_basis="Complete #115 FDE, CStaking reader chain, equal-size ThinLTO STT_FUNC, CFI and LSDA",
                 relocations=dict(path=ev, pointer=["records", i, "relocations"]))
        replacements[w["id"]] = w
    for name in (src, ev):
        pins[name] = sha256((ROOT / name).read_bytes()).hexdigest()
    replace_windows(ROOT, replacements, pins)


if __name__ == "__main__":
    register()
