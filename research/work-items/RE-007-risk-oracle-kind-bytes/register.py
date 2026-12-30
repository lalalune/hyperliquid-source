"""Register the two #115 Oracle byte visitors through the shared registry helper."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, "tools")
from vaults_registry_i3925 import upsert_windows

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
index = Path("research/byte-windows.json")
shard = Path("research/byte-windows/fp-risk.json")
record, source = here/"records.json", here/"bodies.bin"
pins = {str(p): hashlib.sha256(p.read_bytes()).hexdigest() for p in (record, source)}
windows = {}
labels = {0x18779f0: "ReferenceOracleKey::Perp byte visit_seq",
          0x2684b60: "serde_core Vec<OracleKindMap<OraclePx>> byte visit_seq"}
for i, (va, r) in enumerate(zip(labels, json.loads(record.read_bytes())["records"], strict=True)):
    off, size = r["source_offset"], r["bytes"]
    body = source.read_bytes()[off:off+size]
    if (r["start"] != va or r["end"] != va+size or not r["relocation_qualified"] or
            hashlib.sha256(body).hexdigest() != r["source_body_sha256"]):
        raise ValueError("unexpected comparison")
    key = f"node115-risk-oracle-kind-bytes-{va:x}"
    windows[key] = dict(
        id=key, component="risk", target="node115", label=f"{labels[va]} ({va:#x})",
        start=va, end=va+size, target_body_sha256=r["target_body_sha256"],
        source_kind="first-party clean-room rebuild",
        boundary_basis="Complete node #115 .eh_frame FDE and rustc 1.95.0 STT_FUNC with checked unwind",
        evidence=str(record), source=dict(path=str(source), encoding="binary", offset=off,
                                         length=size, body_sha256=r["source_body_sha256"]),
        relocations=dict(path=str(record), pointer=["records", i, "relocations"]))
    if va == 0x2684b60:
        windows[key].update(dependency="vendored-crates", source_kind="serde_core 1.0.229 VecVisitor")
idx = json.loads(index.read_bytes())
seen = set()
for path in [index, *map(Path, idx['shards'])]:
    for w in json.loads(path.read_bytes())['windows']:
        key = w['id']
        if key in windows:
            if path != shard or w != windows[key] or key in seen:
                raise ValueError('changed registration ' + key)
            seen.add(key)
        elif w['target'] == 'node115' and any(w['start'] < row['end'] and row['start'] < w['end']
                                              for row in windows.values()):
            raise ValueError('overlap ' + key)
if seen:
    if seen != windows.keys() or not pins.items() <= idx['evidence_sha256'].items():
        raise ValueError('partial registration or changed evidence')
else:
    pretty = [p for p in (index, shard) if p.read_text(encoding="utf-8").startswith('{\n')]
    print('replaced, added', upsert_windows(list(windows.values()), shard=str(shard), evidence=pins))
    for path in pretty:
        path.write_text(json.dumps(json.loads(path.read_bytes()), indent=2) + '\n', encoding="utf-8")
