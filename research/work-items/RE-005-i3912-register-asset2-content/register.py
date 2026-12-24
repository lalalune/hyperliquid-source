"""Replace the extent mismatch at 0x46afc60 with the shared registry tool."""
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
old, fresh = upsert_windows([dict(
    id="node115-fp-i3908-p02v-46afc60", component="action-wire", target="node115", start=r["start"], end=r["end"],
    label=f"RegisterAssetRequest2 Serialize into serde Content, MessagePack error ({r['start']:#x})",
    target_body_sha256=r["sha256"],
    source=dict(path=path(code), encoding="binary", offset=0, length=len(body), body_sha256=digest(body)),
    source_kind="Independent Rust 1.95.0 on vendored serde 1.0.229 and rmp-serde 1.3.0",
    boundary_basis="Complete #115 FDE and STT_FUNC, equal LSDA and CFI, callees and constants compared", evidence=path(records),
    relocations=dict(path=path(records), pointer=["models", 0, "fields"]))],
    shard="research/byte-windows/assets-p02.json", evidence={path(p): digest(p.read_bytes()) for p in (records, code)})
assert (old, fresh) == (1, 0)
