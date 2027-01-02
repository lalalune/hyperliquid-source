"""Check one-hop peer coverage independently of the local ThinLTO link."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, 'research/work-items/RE-008-alt-state-decoders')
import census

P = Path(__file__).resolve().parent
doc = json.loads((P / 'census.json').read_text())
target = census.Target()
if not (doc["target_sha256"] == census.SHA):
    raise AssertionError()
print("node115", doc["target_sha256"])
own = {w["start"] for w in doc["windows"]}
hashes = {w["body_sha256"] for w in doc["windows"]}
if not (len(own) == len(hashes) == 2):
    raise AssertionError()
peers = {c["target"] for w in doc["windows"] for c in w["children"]} - own
peers.add(target.rel[0x6479948 + 24])
seen = {}
index = json.loads(Path("research/byte-windows.json").read_text())
for file in [None, *index["shards"]]:
    shard = json.loads(Path(file).read_text()) if file else index
    for w in shard["windows"]:
        a = w["start"]
        s = w["source"]
        if s["body_sha256"] in hashes:
            if not (a in own):
                raise AssertionError()
        if a not in peers:
            continue
        if not (a not in seen and w["end"] == target.fde[a]):
            raise AssertionError()
        fields = w.get("relocations", [])
        if isinstance(fields, dict):
            pointer = fields["pointer"]
            fields = json.loads(Path(fields["path"]).read_text())
            for part in pointer:
                fields = fields[part]
        pool = Path(s["path"]).read_bytes()
        if s["encoding"] == "hex":
            pool = bytes.fromhex(pool.decode("ascii"))
        start = s.get("offset", 0)
        b = pool[start:start+s.get("length", w["end"]-a)]
        native = target.read(a, w["end"]-a)
        if not (hashlib.sha256(b).hexdigest() == s["body_sha256"]):
            raise AssertionError()
        if not (hashlib.sha256(native).hexdigest() == w["target_body_sha256"]):
            raise AssertionError()
        stats = census.byte_progress.compare(b, native, fields or [])
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        seen[a] = (w["id"], stats["raw_equal"])
if not (len(peers) == 21 and peers == set(seen)):
    raise AssertionError()
for a, (identifier, raw) in sorted(seen.items()):
    print(hex(a), identifier, "raw" if raw else "qualified")
print("peers", len(peers), "raw", sum(raw for _, raw in seen.values()))
