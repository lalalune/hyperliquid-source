"""Rule (h) audit of the RE-009-i3923-abci-l1map-serializers-wave2 windows that share a compiled body.

The 71 records come from 35 distinct compiled bodies (records.json source_offset). In the source the
callees are black_box stubs, so a body reused at a second #115 address says nothing about the callees
of that copy. A copy may keep credit from the shared body only when every relocation-masked site
resolves to the same destination as in the first record of its group. This script recomputes both
destinations from the node #115 bytes for every later record of each group and lists the differing
ones. With --apply it removes them from research/byte-windows/fp-abci.json and writes rule-h-dups.json.
Without it, it asserts that none of the differing copies is registered.

    python3 research/work-items/RE-009-i3923-abci-l1map-serializers-wave2/rule_h_dups.py
"""
import collections, hashlib, json, struct, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress

HERE = Path(__file__).resolve().parent
SHARD = ROOT / "research/byte-windows/fp-abci.json"
BIN = (ROOT / "artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(BIN).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT_DELTA = 0x1000
PC_RELATIVE = (2, 4, 9, 41, 42)


def resolved(start, x):
    disp = struct.unpack_from("<i", BIN, start + x["offset"] - TEXT_DELTA)[0]
    return start + x["offset"] + disp - x["addend"]


def main():
    recs = json.loads((HERE / "records.json").read_text())["records"]
    groups = collections.OrderedDict()
    for r in recs:
        groups.setdefault(r["source_offset"], []).append(r)
    rows, keep, retire = [], [], []
    for off, members in groups.items():
        first = members[0]
        keep.append(first["id"])
        for r in members[1:]:
            assert [(x["offset"], x["addend"]) for x in r["relocations"]] == [(x["offset"], x["addend"]) for x in first["relocations"]], r["id"]
            sites = []
            for x in r["relocations"]:
                assert x.get("type", x.get("kind")) in PC_RELATIVE, (r["id"], x)
                a, b = resolved(r["start"], x), resolved(first["start"], x)
                if a != b:
                    sites.append(dict(offset=x["offset"], copy=hex(a), first=hex(b)))
            row = dict(id=r["id"], start=hex(r["start"]), bytes=r["size"], raw_equal_bytes=r["raw_equal_bytes"],
                       first_copy=first["id"], source_offset=off, differing_sites=sites)
            rows.append(row)
            (retire if sites else keep).append(r["id"])
            print("%s %d B shares body with %s: %s" % (r["id"], r["size"], first["id"],
                  " ".join("+%d:%s/%s" % (s["offset"], s["copy"], s["first"]) for s in sites) or "same destinations"))
    by = dict((r["id"], r) for r in rows)
    summ = dict(records=len(recs), bodies=len(groups), later_copies=len(rows),
                retired=len(retire), retired_bytes=sum(by[i]["bytes"] for i in retire),
                retired_raw_equal_bytes=sum(by[i]["raw_equal_bytes"] for i in retire), kept=len(keep))
    print("summary", json.dumps(summ, sort_keys=True))
    dead = set(retire)
    if "--apply" in sys.argv:
        d = json.loads(SHARD.read_text())
        before = len(d["windows"])
        d["windows"] = [w for w in d["windows"] if w["id"] not in dead]
        SHARD.write_text(json.dumps(d, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n")
        (HERE / "rule-h-dups.json").write_text(json.dumps(dict(summary=summ, retired=sorted(dead), copies=rows), indent=1, sort_keys=True) + "\n")
        print("removed", before - len(d["windows"]))
    else:
        ids = set(w["id"] for w in byte_progress.load_registry(str(ROOT))["windows"])
        bad = sorted(ids & dead)
        assert not bad, ("registered differing copies", len(bad))
        print("no differing copy is registered")


if __name__ == "__main__":
    main()
