"""hyper::proto::h2::ping::Ponger::poll in node #115, from pinned hyper 0.14.29 and the node's hyper fork.

census.py                                    recheck the stored records against the captured node
census.py --scan OUT PROBE UNITS H2_UNITS    compare the objects of `build.sh OUT PROBE UNITS H2_UNITS` with every uncompared function
census.py --select PKL...                    choose the records from scan results
census.py --register                         write the registry shard
"""
import capstone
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

WINDOW_PREFIX = "node115-h2-ponger-"
SHARD = "research/byte-windows/h2-ponger.json"
TARGETS = {0x2e65fc0, 0x2e83070}


def operands(hit):
    """Reference rows in which a constant read by a sized memory operand is compared over exactly that operand.

    match.py records twelve bytes for unnamed data, so an f64 that has different neighbours in the two images looks different."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    at = {}
    for ins in md.disasm(hit["body"], 0):
        if ins.disp_offset:
            at[ins.address + ins.disp_offset] = max((o.size for o in ins.operands if o.type == capstone.x86.X86_OP_MEM), default=0)
    out = []
    for (mark, what, va), (offset, *_) in zip(hit["sites"], hit["rels"], strict=True):
        size = at.get(offset, 0)
        if mark == "!" and what.startswith("data ") and va and size in (4, 8):
            ours, node = bytes.fromhex(what[5:])[:size], T.at(va, size)
            mark, what = ("=" if ours == node else "!"), "data %s (%d-byte operand)" % (ours.hex(), size)
        out.append((mark, what, va))
    return out


def scan(out, probe, units, h2):
    prior = [w for w in T.registry()[0] if not w["id"].startswith(WINDOW_PREFIX)]
    build, votes = match.Build(sorted((Path(out) / "objects").glob("*.o"))), {}
    hits, _ = build.run(T.free(prior), votes, [])
    hits = {a: [dict(h, sites=operands(h)) for h in hits[a]] for a in hits if a in TARGETS}
    row = dict(harness="%s/%s" % (HERE.name, probe), units="%s, h2 %s" % (units, h2), functions=build.emitted, distinct=len(build.funcs))
    Path(str(out).rstrip("/") + ".pkl").write_bytes(pickle.dumps(dict(row=row, hits=hits, votes=votes)))
    print(json.dumps(row, sort_keys=True))
    for a in sorted(TARGETS & set(hits)):
        for h in hits[a]:
            print(hex(a), "score", h["score"], "literal bytes", h["literal"], h["names"][0])


def main(argv):
    if argv[:1] == ["--scan"]:
        return scan(*argv[1:])
    if argv[:1] == ["--select"]:
        packet.select(HERE, argv[1:], WINDOW_PREFIX)
    doc = json.loads((HERE / "census.json").read_bytes())
    print("verified", json.dumps(packet.verify(HERE, doc), sort_keys=True))
    for r in doc["records"]:
        print(hex(r["start"]), r["end"] - r["start"], r["harness"], r["label"])
    if "--register" in argv:
        packet.register(HERE, WINDOW_PREFIX, SHARD)


if __name__ == "__main__":
    main(sys.argv[1:])
