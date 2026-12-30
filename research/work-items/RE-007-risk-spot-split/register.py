"""Two unequal FDE comparisons with one shared Rust text payload."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, "tools")
import vaults_registry_i3925 as registry

p=Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
records=json.loads((p/"records.json").read_text(encoding="utf-8"))["records"]
existing=registry.load()["windows"]
windows=[]
for r,owner in zip(records,["clearinghouse","user"],strict=True):
    ident=f'node115-risk-spot-split-{r["start"]:x}'
    window={
        "id":ident, "component":"risk", "target":"node115", "comparison_mode":"extent-mismatch",
        "start":r["start"], "end":r["end"],
        "label":f'Spot {owner} signed key split ({r["start"]:#x})',
        "target_body_sha256":r["target_body_sha256"],
        "source_kind":"first-party clean-room rebuild",
        "boundary_basis":"Complete .eh_frame FDE and whole rustc 1.95.0 ThinLTO STT_FUNC, unequal extents",
        "evidence":str(p/"records.json"),
        "source":{"path":str(p/"bodies.bin"), "encoding":"binary", "offset":0,
                  "length":r["source_length"], "body_sha256":r["source_body_sha256"]},
    }
    for w in existing:
        if w["target"]=="node115" and w["start"]<r["end"] and r["start"]<w["end"] and w!=window:
            raise ValueError(w["id"])
    windows.append(window)
hashes={str(p/n):hashlib.sha256((p/n).read_bytes()).hexdigest() for n in ("records.json","bodies.bin")}
print(registry.upsert_windows(windows,shard="research/byte-windows/fp-risk.json",evidence=hashes))
