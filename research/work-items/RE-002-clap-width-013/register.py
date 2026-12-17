"""Check the six p01 witnesses and supersede only the three Wave 2 candidates."""
import json
from pathlib import Path
import sys

here = Path(__file__).resolve().parent
root = here.parents[2]
sys.path.insert(0, str(root / "tools"))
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
    assert r["relocation_qualified"]
    old = [w for w in registry["windows"] if w["target"] == "node115"
           and w["start"] < end and a < w["end"]]
    prior = a in (0x1641950, 0x16422f0, 0x1642c90)
    ident = ("node115-i3929-hse2-" if prior else "node115-clap-width-") + f"{a:x}"
    crate = "textwrap 0.11.0" if r["role"] == "fill" else "clap 2.34.0"
    row = dict(id=ident, label=f"{crate} + unicode-width 0.1.13: {r['symbol']}",
               target="node115", component="foundation", dependency="vendored-crates",
               start=a, end=end, target_body_sha256=r["target_body_sha256"],
               source=dict(path=binary, encoding="binary", offset=r["source_offset"],
                           length=end-a, body_sha256=r["source_body_sha256"]),
               source_kind="published-crate rebuild",
               boundary_basis="Full #115 .eh_frame FDE and rustc 1.95.0 ThinLTO STT_FUNC with matching CFI and LSDA",
               evidence=report, relocations=dict(path=report, pointer=["records", i, "relocations"]))
    if prior:
        previous, = old
        candidate = previous.get("prior_candidate", previous)
        assert candidate["id"] == ident and candidate["target_body_sha256"] == row["target_body_sha256"]
        assert candidate["evidence"].endswith("/RE-002-i3929-harness-same-extent-wave2/census.json")
        assert candidate["dependency"] == row["dependency"] and candidate["start"] == a and candidate["end"] == end
        row["prior_candidate"] = candidate
        assert previous in (candidate, row)
    else:
        witness, = old
        assert witness["id"] == f"node115-i3929-p01clap-{a:x}"
        assert witness["end"] == end and witness["target_body_sha256"] == row["target_body_sha256"]
        assert witness["source"]["body_sha256"] == row["source"]["body_sha256"]
        continue
    rows.append(row)

assert len(rows) == 3
if sys.argv[1:] == ["--apply"]:
    replace_windows(rows, evidence=pins)
else:
    assert not sys.argv[1:]
    assert all(registry["evidence_sha256"][p] == sha for p, sha in pins.items())
    by_id = {w["id"]: w for w in registry["windows"]}
    assert all(by_id[r["id"]] == r for r in rows)
    print("Verified nine dependency comparisons")
