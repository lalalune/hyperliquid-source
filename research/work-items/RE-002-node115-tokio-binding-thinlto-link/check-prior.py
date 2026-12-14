"""Compare the earlier ThinLTO placements with the independent paired rebuild."""
import argparse
from hashlib import sha256
import json
from pathlib import Path


def digest(data):
    return sha256(data).hexdigest()


parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--input-root", type=Path, required=True)
args = parser.parse_args()
packet = Path(__file__).resolve().parent
prior = args.input_root/"earlier"
snapshot = (prior/"research/byte-windows.json").read_bytes()
assert digest(snapshot) == "dd612a2fccdc0467aea8521252d41e95dfa47b5ba1478ece672eda947970c33f"
rows = {r["id"]: r for r in json.loads(snapshot)["windows"]}
proof = json.loads((packet/"linked-comparison.json").read_bytes())
packed = (packet/"linked-code.bin").read_bytes()
assert digest(packed) == proof["code_sha256"]
earlier = prior/"research/work-items/RE-002-node115-thinlto-external-slots-link"
archive = (earlier/"linked-code.bin").read_bytes()
report = (earlier/"linked-comparison.json").read_bytes()
assert digest(archive) == "c5c6a286fc3986fe0bcd1b4c12646a603a7099b5b8bf33955bb92a252474ee43"
assert digest(report) == "ebfa03a959d9bf31eb5b3004c84bdbec13d8de3650bcf5c1a914fb238b24de51"
placed = json.loads(report)["records"]
fields = before = after = applied = 0
for r in proof["records"]:
    x = rows[r["id"]]
    n = r["length"]
    target = packed[r["offset"]:r["offset"]+n]
    assert digest(target) == r["sha256"] == x["target_body_sha256"]
    src = r["builds"][0]["source"]
    raw = (args.input_root/src["path"]).read_bytes()[src["offset"]:src["offset"]+n]
    assert digest(raw) == src["body_sha256"] == r["unlinked_sha256"]
    before += sum(a == b for a, b in zip(raw, target))
    if x["source"] == src:
        assert r["start"] == 0x15fc740
        after += sum(a == b for a, b in zip(raw, target))
        print(r["id"], "earlier source unchanged")
        continue
    assert x["prior_candidate"]["source"] == src
    doc = placed[x["relocations"]["pointer"][1]]
    code = archive[doc["source_offset"]:doc["source_offset"]+n]
    assert doc["id"] == r["id"] and doc["unlinked_sha256"] == digest(raw)
    assert doc["source_body_sha256"] == digest(code) == x["source"]["body_sha256"]
    expected = bytearray(raw)
    for p in doc["placed"]:
        f, = [f for f in r["builds"][0]["fields"] if f[0] == p]
        value = f[3]+f[4]-p-r["start"]
        assert code[p:p+4] == value.to_bytes(4, "little", signed=True) == target[p:p+4]
        expected[p:p+4] = target[p:p+4]
        fields += 1
    assert expected == code
    applied += 1
    after += sum(a == b for a, b in zip(code, target))
    print(r["id"], doc["placed"], digest(code))
assert (fields, applied, before, after, len(packed)) == (23, 5, 1956, 2048, 2140)
print("Prior fields", fields, "equal bytes", 4*fields, "original", before, "earlier", after, "final", len(packed))
