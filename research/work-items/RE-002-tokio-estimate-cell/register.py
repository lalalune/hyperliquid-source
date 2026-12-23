"""Replace only the existing inline vendored-crates candidate. MIT."""
import json
from pathlib import Path
import sys

from cell import A, HERE, digest, readers, require

sys.path.insert(0, "tools")
from vaults_registry_i3925 import load, replace_windows

p = HERE.relative_to(Path.cwd())
record, code = [str(p/f) for f in ("records.json", "bodies.bin")]
pins = {s: digest(Path(s).read_bytes()) for s in (record, code)}
doc = json.loads(Path(record).read_bytes())
row = doc["records"][0]
reg = load()
require(reg["targets"]["node115"]["sha256"] == doc["target_sha256"] == readers.SHA, "target")
end = readers.Image().fdes[A]
require((row["start"], row["end"], row["source_offset"]) == (A, end, 0), "extent")
require(digest(Path(code).read_bytes()[:end-A]) == row["source_body_sha256"], "compiler body")
require(row["relocation_qualified"] and not doc["checks"]["prior"]["relocation_qualified"], "delta")
current, = [w for w in reg["windows"] if w["target"] == "node115" and w["start"] < end and A < w["end"]]
old = current.get("prior_candidate", current)
require(old["id"] == "node115-i3929-hse-2a940a0" and old["dependency"] == "vendored-crates" and
        old["evidence"].endswith("/RE-002-i3929-harness-same-extent-census/census.json") and
        old["relocations"]["pointer"] == ["records", 1123, "relocations"], "unexpected owner")
require((old["start"], old["end"], old["target_body_sha256"]) ==
        (A, end, row["target_body_sha256"]), "target body")
new = dict(old, source=dict(path=code, encoding="binary", offset=0, length=end-A,
                            body_sha256=row["source_body_sha256"]),
           label="Tokio blocking Cell drop for eth_estimateGas with modeled job",
           source_kind="Tokio 1.53.1 with independent Rust estimate input and output layouts",
           boundary_basis="Complete FDE, CFA, LSDA and STT_FUNC with task table and three callback references",
           prior_candidate=old, evidence=record,
           relocations=dict(path=record, pointer=["records", 0, "relocations"]))
require(current in (old, new), "competing registration")
if sys.argv[1:] == ["--apply"]:
    replace_windows([new], evidence=pins)
else:
    require(not sys.argv[1:] and current == new, "registration")
    require(all(reg["evidence_sha256"][k] == v for k, v in pins.items()), "evidence")
    print("Verified", new["id"])
