"""Map iterator and shared constructor edits: harness rematch (issue #11389).

census.py                      recheck every stored record against the captured node
census.py --select PKL...      choose records from sweep.py results (shell patterns)
census.py --register           write the registry shard
"""
import json
import re
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-002-node115-harness-rematch-01/rematch"))
import packet  # noqa: E402
import pick  # noqa: E402

WINDOW_PREFIX = "node115-harness-rematch-map-writers-"
SHARD = "research/byte-windows/harness-rematch-map-writers.json"

same_function = pick.same_function


def same_named_function(name, label):
    """Some registry labels give the mangled name in brackets after a sentence. Compare that name, not the sentence."""
    m = re.search(r"\((_ZN[^)]+)\)", label)
    return same_function(name, m[1] if m else label)


pick.same_function = same_named_function


def build_delta(records, bodies_sha256, census_sha256):
    """Rows for tools/register_census_delta.py. Replaced partial windows keep their id and need --register."""
    rel = HERE.relative_to(packet.T.ROOT).as_posix()
    rows = packet.windows(HERE, dict(records=records))
    return dict(windows=[w for w in rows if w["id"].startswith(WINDOW_PREFIX)],
                evidence_sha256={rel + "/bodies.bin": bodies_sha256, rel + "/census.json": census_sha256})


def main(argv):
    if argv[:1] == ["--select"]:
        excluded = set()
        while "--exclude" in argv:
            i = argv.index("--exclude")
            excluded |= {int(x.split()[0], 16) for x in open(argv[i + 1]) if x.startswith("0x")}
            del argv[i:i + 2]
        packet.select(HERE, argv[1:], WINDOW_PREFIX, excluded)
    doc = json.loads((HERE / "census.json").read_bytes())
    print("skipped", json.dumps(doc["skipped"]))
    print("verified", json.dumps(packet.verify(HERE, doc)))
    if "--register" in argv:
        packet.register(HERE, WINDOW_PREFIX, SHARD)


if __name__ == "__main__":
    main(sys.argv[1:])
