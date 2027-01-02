"""Rule (h) audit of the abci FDE component twins (node115-fde-comptwin-*).

A twin may reuse the canonical source body only when every relocation-masked
site resolves to the same destination in twin and canonical (same callees, the
same .rodata literals and the same GOT / .data.rel.ro slots). This script
recomputes, from node #115 bytes, both destinations of every PC-relative
relocation field of every windows-component.json record whose canonical window
belongs to the abci component, checks them against the recorded
relocation_destinations, and lists the records whose destinations differ.

    python3 research/work-items/RE-001-node115-foundation-fde-twins/rule_h_abci.py

It asserts that every recorded abci twin resolves alike at every site. rebuild.py --component
drops differing twins of abci canonicals (STRICT_COMPONENTS); rule-h-abci-before.json is this
check run on the records before that rerun (93 of 101 differed).
"""
import hashlib, json, struct, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress

HERE = Path(__file__).resolve().parent
REC = HERE / "windows-component.json"
TEXT_DELTA = 0x1000
PC_RELATIVE = (2, 4, 9, 41, 42)
BIN = (ROOT / "artifacts/node/115/hl-node").read_bytes()
if not (hashlib.sha256(BIN).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
COMPONENT = "abci"
REASON = ("rule (h): at least one relocation-masked site resolves to a different destination "
          "(callee, .rodata literal or data slot) than in the canonical window, so the canonical source does not describe this function")


def resolved(start, offset, addend):
    disp = struct.unpack_from("<i", BIN, start + offset - TEXT_DELTA)[0]
    return start + offset + disp - addend


def main():
    doc = json.loads(REC.read_text())
    windows = byte_progress.load_registry(str(ROOT))["windows"]
    comp_of = dict((w["id"], w["component"]) for w in windows)
    rows, same, differ = [], [], []
    for i, r in enumerate(doc["records"]):
        if comp_of.get(r["canonical"]) != COMPONENT:
            continue
        rels, dests = r["relocations"], r["relocation_destinations"]
        if not (len(rels) == len(dests)):
            raise AssertionError(r["id"])
        sites = []
        for x, d in zip(rels, dests):
            kind = x.get("kind", x.get("type"))
            if not (kind in PC_RELATIVE and kind == d["kind"]):
                raise AssertionError((r["id"], x))
            a = resolved(r["start"], x["offset"], x["addend"])
            b = resolved(r["canonical_start"], x["offset"], x["addend"])
            if not ((hex(a), hex(b)) == (d["va"], d["canonical_va"])):
                raise AssertionError((r["id"], x["offset"], hex(a), hex(b), d))
            sites.append(dict(offset=x["offset"], section=d["section"], twin=hex(a), canonical=hex(b), same=a == b))
        ok = all(s["same"] for s in sites)
        n = r["end"] - r["start"]
        row = dict(index=i, id=r["id"], start=hex(r["start"]), bytes=n, canonical=r["canonical"],
                   raw_equal_bytes=r["comparison"]["raw_equal_bytes"], same_destinations=ok,
                   differing_sites=[s for s in sites if not s["same"]])
        rows.append(row)
        (same if ok else differ).append(row)
        print("%s %s %d B canonical %s %s" % (r["id"], "same" if ok else "DIFFER", n, r["canonical"],
              " ".join("+%d:%s:%s/%s" % (s["offset"], s["section"], s["twin"], s["canonical"]) for s in row["differing_sites"])))
    summ = dict(component=COMPONENT, records=len(rows),
                same=len(same), same_bytes=sum(r["bytes"] for r in same),
                differ=len(differ), differ_bytes=sum(r["bytes"] for r in differ),
                differ_raw_equal_bytes=sum(r["raw_equal_bytes"] for r in differ))
    print("summary", json.dumps(summ, sort_keys=True))
    if not (not differ):
        raise AssertionError(("abci twins with differing destinations are still recorded", [r["id"] for r in differ]))
    ids = set(w["id"] for w in windows)
    if not (all(r["id"] in ids for r in same)):
        raise AssertionError("kept abci twin not registered")
    print("every recorded abci twin resolves every masked site to the canonical destination")


if __name__ == "__main__":
    main()
