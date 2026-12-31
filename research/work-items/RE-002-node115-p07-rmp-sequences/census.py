"""rmp-serde sequence writers of map fields in node #115 (vendored-crates part p07) (adapted from RE-002-node115-state-sequence-writers/census.py, MIT).

census.py                        recheck the stored records against the captured node
census.py --scan OUT MODE UNITS  compare the objects of `build.sh OUT UNITS` (MODE is a label) with every uncompared function, write OUT.pkl
census.py --select PKL...        choose the records from scan results
census.py --register             write the registry shard
"""
import json
from pathlib import Path
import pickle
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-002-node115-harness-rematch-01/rematch"))
import packet  # noqa: E402
import match  # noqa: E402
import target as T  # noqa: E402

WINDOW_PREFIX = "node115-p07-rmp-seq-"
SHARD = "research/byte-windows/p07-rmp-sequences.json"
# start: (component, what it writes); the component is that of the caller, the code is a published-crate (rmp-serde) instance
OWNERS = {
    0x22055B0: ("l1-shared", "rmp-serde 1.3.0 collect_seq of ValueState field hvs, sequence of (B20 hash newtype, ()), in UniqueKeyState<VoteGlobalAction, _, B20, ()>"),
    0x223DBE0: ("abci", "rmp-serde 1.3.0 collect_seq of spot deploy token_name_to_canonical_deployer, sequence of (TokenName, User)"),
}


def scan(out, mode, units):
    prior = [w for w in T.registry()[0] if not w["id"].startswith(WINDOW_PREFIX)]
    build, votes = match.Build(sorted((Path(out) / "objects").glob("*.o"))), {}
    hits, _ = build.run(T.free(prior), votes, [])
    row = dict(harness=HERE.name + "/" + mode, units=units, functions=build.emitted, distinct=len(build.funcs))
    Path(str(out).rstrip("/") + ".pkl").write_bytes(pickle.dumps(dict(row=row, hits=hits, votes=votes)))
    print(json.dumps(row, sort_keys=True))
    for a in sorted(hits):
        h = hits[a][0]
        print(hex(a), "bytes", len(h["body"]), "literal", h["literal"], "score", h["score"], h["names"][0])


def select(argv):
    """packet.select keeps only the functions whose owner it knows, so the owners above are put in its place."""
    packet.owner = lambda symbol, *rest: ("foundation", "vendored-crates")
    packet.private = lambda refs: False
    doc = packet.select(HERE, argv, WINDOW_PREFIX, set(T.FDE) - set(OWNERS))
    doc["records"] = [r for r in doc["records"] if r["start"] in OWNERS]
    for r in doc["records"]:
        r["component"], what = OWNERS[r["start"]]
        r["dependency"] = "vendored-crates"
        r["label"] = "%s (0x%x)" % (what, r["start"])
    doc["skipped"] = {}
    (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":"), sort_keys=True) + "\n")


def main(argv):
    if argv[:1] == ["--scan"]:
        return scan(*argv[1:])
    if argv[:1] == ["--select"]:
        select(argv[1:])
    doc = json.loads((HERE / "census.json").read_bytes())
    print("verified", json.dumps(packet.verify(HERE, doc), sort_keys=True))
    for r in doc["records"]:
        print(hex(r["start"]), r["end"] - r["start"], r["raw_equal_bytes"], r["component"], r["label"])
    if "--register" in argv:
        packet.register(HERE, WINDOW_PREFIX, SHARD)


if __name__ == "__main__":
    main(sys.argv[1:])
