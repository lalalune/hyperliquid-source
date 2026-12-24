"""Add the windows with the shared registry tool."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE)]
from replay import digest
from vaults_registry_i3925 import upsert_windows

records, code = HERE / "records.json", HERE / "bodies.bin"
proof = json.loads(records.read_bytes())
path = lambda p: str(p.relative_to(ROOT))
NAMES = {0x4726ea0: "jj", 0x472b180: "l", 0x472d5c0: "a"}
windows, offset = [], 0
for r in proof["records"]:
    body = bytes.fromhex(proof["models"][r["model"]]["body"])
    assert code.read_bytes()[offset:offset+len(body)] == body
    windows.append(dict(
        id=f"node115-vote-global-arm-pretty-{r['start']:x}", component="action-wire", target="node115", start=r["start"], end=r["end"],
        label=f"VoteGlobalAction variant {NAMES[r['start']]}, tagged indented JSON ({r['start']:#x})", target_body_sha256=r["sha256"],
        source=dict(path=path(code), encoding="binary", offset=offset, length=len(body), body_sha256=digest(body)),
        source_kind="Independent Rust 1.95.0 on vendored serde 1.0.229 and serde_json 1.0.154",
        boundary_basis="Complete #115 FDE and STT_FUNC, equal CFI, callees and constants compared", evidence=path(records),
        relocations=dict(path=path(records), pointer=["models", r["model"], "fields"])))
    offset += len(body)
upsert_windows(windows, shard="research/byte-windows/action-wire-3912-dec24.json",
               evidence={path(p): digest(p.read_bytes()) for p in (records, code)})
