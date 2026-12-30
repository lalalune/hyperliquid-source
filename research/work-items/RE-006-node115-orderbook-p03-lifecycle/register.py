"""Register this packet in its own shard research/byte-windows/fp-orderbook-p03.json and pin its evidence. Run from the root."""
import hashlib
import json
from pathlib import Path

PACKET = "research/work-items/RE-006-node115-orderbook-p03-lifecycle"
SHARD = "research/byte-windows/fp-orderbook-p03.json"
reg_path = Path("research/byte-windows.json")
text = reg_path.read_text(encoding="utf-8")
reg = json.loads(text)
doc = json.loads(Path(PACKET, "windows.json").read_text(encoding="utf-8"))
shard = json.loads(Path(SHARD).read_text(encoding="utf-8")) if Path(SHARD).exists() else {"schema_version": 1, "windows": []}
shard["windows"] = [w for w in shard["windows"] if not w["id"].startswith(doc["window_prefix"])] + doc["windows"]
Path(SHARD).write_text(json.dumps(shard, indent=1) + chr(10), encoding="utf-8")
if SHARD not in reg["shards"]:
    reg["shards"].append(SHARD)
for name in ("README.md", "windows.json", "bodies.bin"):
    rel = PACKET + "/" + name
    reg["evidence_sha256"][rel] = hashlib.sha256(Path(rel).read_bytes()).hexdigest()
for ascii_only in (False, True):
    if json.dumps(json.loads(text), separators=(",", ":"), ensure_ascii=ascii_only) + text[len(text.rstrip()):] == text:
        reg_path.write_text(json.dumps(reg, separators=(",", ":"), ensure_ascii=ascii_only) + text[len(text.rstrip()):], encoding="utf-8")
        break
else:
    raise SystemExit("registry serialization differs; not rewritten")
print("registered", len(doc["windows"]), "windows in", SHARD)
