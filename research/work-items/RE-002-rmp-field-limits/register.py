"""Replace only these four inline HSE records through the shard-aware registry."""
import json
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
root = Path.cwd()
sys.path.insert(0, "tools")
from byte_progress import digest
from vaults_registry_i3925 import load, replace_windows

report, binary = [str((here / name).relative_to(root)) for name in ("records.json", "bodies.bin")]
pins = {p: digest((root / p).read_bytes()) for p in (report, binary)}
doc = json.loads((root / report).read_bytes())
registry = load()
assert registry["targets"]["node115"]["sha256"] == doc["target_sha256"]
rows = []
for i, r in enumerate(doc["records"]):
    a, end = r["start"], r["end"]
    layout = r["build"] == "layout"
    suffix, wave, role = ("", "census", "error offset") if layout else ("3", "wave3", "field limit")
    assert r["relocation_qualified"] and end - a == (707 if layout else 705)
    current, = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < end and a < w["end"]]
    old = current.get("prior_candidate", current)
    assert old["id"] == f"node115-i3929-hse{suffix}-{a:x}" and old["dependency"] == "vendored-crates"
    assert old["evidence"].endswith(f"/RE-002-i3929-harness-same-extent-{wave}/census.json")
    assert (old["start"], old["end"], old["target_body_sha256"]) == (a, end, r["target_body_sha256"])
    row = dict(old, label=f"rmp-serde 1.3.0 {role} {r['parameter']}: {r['symbol']}",
               source=dict(path=binary, encoding="binary", offset=r["source_offset"],
                           length=end-a, body_sha256=r["source_body_sha256"]),
               boundary_basis="Full #115 .eh_frame FDE and rustc 1.95.0 ThinLTO STT_FUNC with matching CFI",
               evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"]),
               prior_candidate=old)
    if a in (0x341a710, 0x3471dc0, 0x33ec3f0, 0x3406ed0, 0x349ca30):
        assert 'RE-002-node115-harness-rematch-' in current['evidence']
        assert current['source']['body_sha256'] == r['source_body_sha256']
        continue
    assert current in (old, row)
    rows.append(row)
assert len(rows) == 4
if sys.argv[1:] == ["--apply"]:
    replace_windows(rows, evidence=pins)
else:
    assert not sys.argv[1:]
    assert all(registry["evidence_sha256"][p] == sha for p, sha in pins.items())
    by_id = {w["id"]: w for w in registry["windows"]}
    assert all(by_id[r["id"]] == r for r in rows)
    print("Verified four replacements and five existing matches")
