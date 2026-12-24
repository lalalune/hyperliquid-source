"""Add the window with the shared registry tool."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE)]
from replay import digest
from vaults_registry_i3925 import upsert_windows

records, code = HERE / "records.json", HERE / "body.bin"
r, = json.loads(records.read_bytes())["records"]
body = code.read_bytes()
path = lambda p: str(p.relative_to(ROOT))
upsert_windows([dict(
    id=f"node115-l1-vote-compact-{r['start']:x}", component="action-wire", target="node115", start=r["start"], end=r["end"],
    label=f"ValidatorL1VoteAction compact JSON Serialize, untagged ({r['start']:#x})", target_body_sha256=r["sha256"],
    source=dict(path=path(code), encoding="binary", offset=0, length=len(body), body_sha256=digest(body)),
    source_kind="Independent Rust 1.95.0 on vendored serde 1.0.229 and serde_json 1.0.154",
    boundary_basis="Complete #115 FDE and STT_FUNC, equal CFI, callees and constants compared", evidence=path(records),
    relocations=dict(path=path(records), pointer=["models", 0, "fields"]))],
    shard="research/byte-windows/fp-action-wire.json", evidence={path(p): digest(p.read_bytes()) for p in (records, code)})
