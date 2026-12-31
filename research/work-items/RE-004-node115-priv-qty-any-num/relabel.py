"""Name the visitor of each any_num copy after the error formatters it calls.

Copies of one shape are identical apart from call and data displacements, so
the census picks one harness body per shape. Each body calls one or more
69-byte rmp error formatters of the visitor own type. Their registered windows
from RE-004-i3908-assets-priv-qty-serde-errors, whose type names were checked
against the .rodata format templates there, name that type. This script
rewrites the symbol of each census window accordingly and prints the calls.
Run from the repository root:
    python3 -B research/work-items/RE-004-node115-priv-qty-any-num/relabel.py
    python3 -B research/work-items/RE-004-node115-priv-qty-any-num/relabel.py --check
"""
import glob, json, re, struct, sys
from pathlib import Path
sys.path.insert(0, "research/work-items/RE-008-alt-state-decoders")
import census

PACKET = Path("research/work-items/RE-004-node115-priv-qty-any-num")
MODS = dict(WeiPriv="wei", SzPriv="sz", NtlPriv="ntl", BigNtlPriv="big", NtliPriv="ntli", SziPriv="szi", PxPriv="px")


def formatter_labels():
    out = dict()
    for f in sorted(glob.glob("research/byte-windows/*.json")):
        d = json.load(open(f))
        rows = d if isinstance(d, list) else d.get("windows", [])
        for w in rows:
            if w.get("id", "").startswith("node115-fp-i3908-priv-qty-err-"):
                out[w["start"]] = w["label"]
    return out


def formatter_calls(t, w, labels):
    body = t.read(w["start"], w["end"] - w["start"])
    hits = []
    for i in range(len(body) - 4):
        if body[i] == 0xE8:
            dest = w["start"] + i + 5 + struct.unpack("\x3ci", body[i + 1:i + 5])[0]
            if dest in labels:
                hits.append((i, dest))
    return hits


def main():
    check = "--check" in sys.argv
    t = census.Target()
    labels = formatter_labels()
    path = PACKET / "census.json"
    data = json.load(open(path))
    changed = False
    for w in data["windows"]:
        hits = formatter_calls(t, w, labels)
        if not hits and "Priv as " not in w["symbol"]:
            print("0x%x: no formatter call, label kept: %s" % (w["start"], w["symbol"][:120]))
            continue
        types = set(labels[d].split(" ")[0] for _, d in hits)
        assert len(types) == 1, (hex(w["start"]), types)
        ty = types.pop()
        for i, d in hits:
            print("0x%x +0x%x calls 0x%x (%s)" % (w["start"], i, d, labels[d]))
        print("0x%x: visitor of %s" % (w["start"], ty))
        want = re.sub(r"priv_qty::\w+::\w+::\w+Priv", "priv_qty::first::%s::%s" % (MODS[ty], ty), w["symbol"])
        if want != w["symbol"]:
            changed = True
            w["symbol"] = want
    if check:
        assert not changed, "census.json symbols do not follow the formatter callees"
        print("symbols consistent")
    elif changed:
        path.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
