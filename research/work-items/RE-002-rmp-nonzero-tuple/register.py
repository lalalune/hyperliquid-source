"""Replay against the four existing rematch-05 rows without replacing them."""
import json
from pathlib import Path
import sys

sys.path.insert(0, "tools")
from byte_progress import digest
from vaults_registry_i3925 import load

p = Path(__file__).resolve().parent
doc = json.loads((p / "records.json").read_bytes())
code = (p / "bodies.bin").read_bytes()
reg = load()
assert not sys.argv[1:]
assert reg["targets"]["node115"]["sha256"] == doc["target_sha256"]
seen = set()
for reader in doc["records"]:
    for r in (reader, reader["visitor"]):
        a, end = r["start"], r["end"]
        current, = [w for w in reg["windows"] if w["target"] == "node115"
                    and w["start"] < end and a < w["end"]]
        assert current["dependency"] == "vendored-crates"
        assert current["evidence"].endswith("/RE-002-node115-harness-rematch-05/census.json")
        assert all(current[k] == r[k] for k in ("start", "end", "target_body_sha256"))
        assert r["relocation_qualified"] and end - a == r["bytes"]
        off = r["source_offset"]
        assert digest(code[off:off+end-a]) == r["source_body_sha256"] == current["source"]["body_sha256"]
        seen.add(a)
assert seen == {0x18f56d0, 0x3183510, 0x1816470, 0x2f9de60}
print("Two readers and two visitors verified against existing rows")
