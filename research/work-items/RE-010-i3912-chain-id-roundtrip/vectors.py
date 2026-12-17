"""Pair the #115 typed action serializer with both digest paths at U256 boundaries."""
import json
from pathlib import Path
import sys

BASE = Path("research/work-items")
WRAPPERS = BASE/"RE-005-i3912-eip712-action-wrappers"
sys.path.insert(0, str(WRAPPERS))
from samples import signed, inputs, model, sample, IDS, require
from check import sha


def generate():
    img = model.load_image()
    oracle = signed.Oracle(img)
    recovered = BASE/"RE-010-i3912-payload-recovery"
    slots = json.loads((recovered/"records.json").read_bytes())
    proof = json.loads((WRAPPERS/"records.json").read_bytes())
    require(slots["target_sha256"] == proof["target_sha256"] == model.SHA256, "node digest")
    digests = (WRAPPERS/"digests.txt").read_bytes()
    require(sha(digests) == proof["replay_sha256"] and proof["chain_ids"] == list(IDS), "vectors")
    hashes = {}
    for pos, line in enumerate(digests.decode().splitlines()):
        builder, digest = line.split()
        hashes[pos//40, int(builder, 16)] = digest
    require(len(hashes) == 320, "digest inventory")
    builders = {r["start"]: k for k, r in inputs(img).items()}
    layouts = signed.layouts()
    rows = ["index\tcase\tchain_le\tmode\tdata\tbody\tdirect\tmulti"]
    for r in sorted(slots["records"], key=lambda row: row["index"]):
        index, name = r["index"], r["action"]
        va, cid, layout = layouts[name, False]
        multi = layouts[name, True][0]
        require(multi == r["wrapper"], "paired multisig recovery")
        for i, chain_id in enumerate(IDS):
            buf, strings = sample(chain_id, cid, layout)
            named, human = i % 2 == 0, bool(i & 2)
            wire = oracle.wire(index, buf, strings, named, human)
            require(hex(chain_id).encode().hex() in wire, "domain on the wire")
            row = (str(index), str(i), chain_id.to_bytes(32, "little").hex(),
                   "map" if named else "array", "hex" if human else "binary",
                   wire, hashes[i, builders[va]], hashes[i, builders[multi]])
            rows.append("\t".join(row))
    require(len(rows) == 161, "action inventory")
    return ("\n".join(rows)+"\n").encode()


if __name__ == "__main__":
    data = generate()
    target = Path(__file__).with_name("vectors.tsv")
    if sys.argv[1:] == ["--write"]:
        target.write_bytes(data)
    require(target.read_bytes() == data, "stale vectors")
    print("Linux x86-64 #115", model.SHA256)
    print("160 static bodies across 20 actions, 320 paired digests", sha(data))
