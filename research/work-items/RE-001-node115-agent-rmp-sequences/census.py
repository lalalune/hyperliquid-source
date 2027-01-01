"""Serializers of nested map sequences (agent tracker, epoch tracker) in node #115.

census.py                        recheck the stored records against the captured node
census.py --scan OUT UNITS [FEATURE]   compare the objects of `build.sh OUT UNITS [FEATURE]` with every uncompared function, write OUT.pkl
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

WINDOW_PREFIX = "node115-agent-rmp-sequences-"
SHARD = "research/byte-windows/agent-rmp-sequences.json"
# start: (component, what it writes); the component is that of the registered sibling writers with the same caller
OWNERS = {
    0x22304B0: ("exchange", "AgentTracker user_to_extra_agents, sequence of (account, [ExtraAgent])"),
    0x415C1D0: ("abci", "second copy of the user_to_extra_agents sequence writer"),
    0x2202890: ("exchange", "AgentTracker user_to_pending_agent_removals, sequence of (account, {(agent, time)})"),
    0x4147640: ("abci", "second copy of the user_to_pending_agent_removals sequence writer"),
    0x2236E50: ("staking", "EpochTracker, sequence of (number, {account})"),
    0x2286C80: ("exchange", "(agent, time) pair of user_to_pending_agent_removals, buffered MessagePack writer"),
    0x41B97D0: ("abci", "second copy of the buffered (agent, time) pair writer"),
    0x252E4F0: ("exchange", "AgentTracker user_to_pending_agent_removals, pretty JSON sequence"),
    0x5011AE0: ("exchange", "second copy of the user_to_pending_agent_removals pretty JSON sequence"),
}


def scan(out, units, feature=""):
    prior = [w for w in T.registry()[0] if not w["id"].startswith(WINDOW_PREFIX)]
    build, votes = match.Build(sorted((Path(out) / "objects").glob("*.o"))), {}
    hits, _ = build.run(T.free(prior), votes, [])
    row = dict(harness=HERE.name + "/harness", units=(units + " " + feature).strip(), functions=build.emitted, distinct=len(build.funcs))
    Path(str(out).rstrip("/") + ".pkl").write_bytes(pickle.dumps(dict(row=row, hits=hits, votes=votes)))
    print(json.dumps(row))
    for a in sorted(hits):
        h = hits[a][0]
        print(hex(a), "bytes", len(h["body"]), "literal", h["literal"], "score", h["score"], h["names"][0])


def select(argv):
    """packet.select keeps only the functions whose owner it knows, so the owners above are put in its place."""
    packet.owner = lambda symbol, *rest: ("foundation", "vendored-crates")
    packet.private = lambda refs: False
    doc = packet.select(HERE, argv, WINDOW_PREFIX, set(T.FDE) - set(OWNERS))
    for r in doc["records"]:
        if r["start"] not in OWNERS:
            raise ValueError("no known owner for record start: %#x" % r["start"])
        r["component"], what = OWNERS[r["start"]]
        r["dependency"] = None
        r["label"] = "%s (0x%x)" % (what, r["start"])
    doc["skipped"] = {}
    (HERE / "census.json").write_text(json.dumps(doc, separators=(",", ":")) + "\n")


def main(argv):
    if argv[:1] == ["--scan"]:
        return scan(*argv[1:])
    if argv[:1] == ["--select"]:
        select(argv[1:])
    doc = json.loads((HERE / "census.json").read_bytes())
    print("verified", json.dumps(packet.verify(HERE, doc)))
    for r in doc["records"]:
        print(hex(r["start"]), r["end"] - r["start"], r["raw_equal_bytes"], r["component"], r["label"])
    if "--register" in argv:
        packet.register(HERE, WINDOW_PREFIX, SHARD)


if __name__ == "__main__":
    main(sys.argv[1:])
