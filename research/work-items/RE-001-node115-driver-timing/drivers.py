"""RE-001 #3929 | driver and constructor membership against the map review. MIT."""
import csv
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-001-node115-consensus-timeout-chain"))
import compare_chain as c
CTOR, DROP, DISPLAY, DAILY, OBSERVE = 0x51c9cb0, 0x51c4410, 0x5616320, 0x64e0f98, 0x64e1020

SLOW, FAST, SPAWN, TABLE = 0x5a34440, 0x5a6e1e0, 0x5a6cbc0, 0x64b8a00
SLOT, LOCATION = 0x64ebbc8, 0x64a3648
CANDIDATES = (SPAWN, SLOW, FAST, CTOR, DROP, DISPLAY, 0x1548bb0, 0x1546700)
PROFILES = [(SLOW, 0x5a3468a, b"node_slow", .5, 0x2b8), (FAST, 0x5a6e22a, b"node_fast", .35, 0x578)]


def driver(img, call, name, threshold, offset):
    b = c.read(img, call-28, 34)
    if not (b[:3] == b"\x48\x8d\x35" and b[7:11] == b"\x48\x8d\xbc\x24"):
        raise AssertionError()
    if not (b[15:19] == b"\xf2\x0f\x10\x05" and b[23:30] == b"\xba\x09\0\0\0\xff\x15"):
        raise AssertionError()
    if not (c.dest(b, call-28, 30) == SLOT):
        raise AssertionError()
    prefix, number = (c.dest(b, call-28, o) for o in (3, 19))
    values = c.read(img, prefix, 9), c.read(img, number, 8), b[11:15]

    def match(n, t, out):
        return values == (n, struct.pack("<d", t), struct.pack("<I", out))

    if not (match(name, threshold, offset)):
        raise AssertionError()
    other, = [x for x in PROFILES if x[1] != call]
    if not (not match(other[2], threshold, offset)):
        raise AssertionError()
    if not (not match(name, other[3], offset)):
        raise AssertionError()
    if not (not match(name, threshold, other[4])):
        raise AssertionError()
    return dict(site=call, instructions=b.hex(), prefix=prefix, name=name.decode(),
                threshold=threshold, scalar=number, stack=offset)


def main(prior, out):
    if not (__debug__):
        raise AssertionError()
    if not (c.sha(prior.read_bytes()) == "60a04c4e355b99e1abaf121b61ece7719a51ba03d49b36825c826597de011666"):
        raise AssertionError()
    with prior.open() as stream:
        baseline = {int(x["start"],16):x for x in csv.DictReader(stream, delimiter="\t")}
    img = c.Image(c.TARGET.read_bytes())
    if not (c.sha(img.data) == c.SHA):
        raise AssertionError()
    ends = dict(c.load_fdes(img.data))
    edges, inc, loc, _, _, slots, _, misses, indirect, family, strict = c.inv.graph(img, ends, set())
    if not (inc[CTOR] == {SLOW, FAST} and inc[SLOW] == {SPAWN}):
        raise AssertionError()
    if not (img.relative[TABLE] == 0x5a579d0 and img.relative[TABLE+24] == SLOW):
        raise AssertionError()
    if not (c.read(img,TABLE+8,16) == struct.pack("<QQ", 184, 8)):
        raise AssertionError()
    if not ((0x5a6ce58, "table", SLOW, TABLE+24) in edges[SPAWN]):
        raise AssertionError()
    if not ((0x5a6ce67, "branch_slot", 0x15d63c0, 0x64e1750) in edges[SPAWN]):
        raise AssertionError()
    label = b"node slow abci_state driver"
    launch = c.read(img, 0x5a6ce51, 28)
    if not (c.read(img, c.dest(launch, 0x5a6ce51, 3), len(label)) == label):
        raise AssertionError()
    if not (c.dest(launch, 0x5a6ce51, 10) == TABLE and launch[14:19] == b"\xbe\x1b\0\0\0"):
        raise AssertionError()
    if not (img.relative[SLOT] == CTOR and img.relative[0x64e71d0] == FAST):
        raise AssertionError()
    profiles = []
    for a, pc, name, value, off in PROFILES:
        if not ((pc, "branch_slot", CTOR, SLOT) in edges[a]):
            raise AssertionError()
        if not (any(d == LOCATION and path == "node/src/abci_latency_sampler.rs" for _,d,path in loc[a])):
            raise AssertionError()
        if not (sum(path == "node/src/node.rs" for _,d,path in loc[a]) >= 2):
            raise AssertionError()
        profiles.append(driver(img, pc, name, value, off))
    if not (sum(slot == OBSERVE for *_,slot in edges[CTOR]) == 3):
        raise AssertionError()
    if not (sum(slot == DAILY for *_,slot in edges[CTOR]) == 1):
        raise AssertionError()
    if not (sum(d == DROP for _,_,d,_ in edges[CTOR]) == 3):
        raise AssertionError()
    if not (any(d == DISPLAY and k == "lea" for _,k,d,_ in edges[CTOR])):
        raise AssertionError()
    if not (baseline[FAST]["component"] == "node-runtime" and baseline[FAST]["status"] == "open"):
        raise AssertionError()
    if not (SLOW not in baseline and CTOR not in baseline):
        raise AssertionError()
    doc = json.loads((HERE/"census.json").read_text())
    row = doc["records"][0]
    if not (doc["target"] == c.SHA and row["start"] == CTOR and row["end"] == ends[CTOR]):
        raise AssertionError()
    if not (row["target"] == c.read(img, CTOR, ends[CTOR]-CTOR).hex()):
        raise AssertionError()
    if not (row["comparison"]["relocation_qualified"]):
        raise AssertionError()
    print("node 115", c.SHA)
    refs = {}
    for a in CANDIDATES:
        incoming = sorted((src, pc, kind, slot) for src in inc[a]
                          for pc,kind,d,slot in edges[src] if d == a)
        rel = sorted(slot for slot,d in img.relative.items() if d == a)
        print(hex(a), hex(ends[a]), len(inc[a]), len(rel), len(loc[a]), len(edges[a]),
              misses[a], indirect[a], hex(family[a]), hex(strict[a]))
        refs[hex(a)] = dict(end=ends[a], incoming=incoming, outgoing=sorted(edges[a]),
                            locations=sorted(loc[a]), slots=rel, family=family[a], strict=strict[a],
                            unresolved=misses[a], indirect=indirect[a])
    result = dict(target=c.SHA, profiles=profiles, launch=launch.hex(), thread=label.decode(),
                  vtable=[img.relative[TABLE],184,8,SLOW], graph=refs)
    record = json.dumps(result, sort_keys=True, separators=(",",":"))+"\n"
    if "--write" in sys.argv:
        (HERE/"drivers.json").write_text(record)
    if not ((HERE/"drivers.json").read_text() == record):
        raise AssertionError()

    from collections import Counter
    members = {a:r for a,r in baseline.items() if r["component"] == "node-runtime"}
    for a, status, reason in [(SLOW,"open","task vtable and sampler Location"),
                              (CTOR,"reloc","both ABCI profiles")]:
        members[a] = dict(start=hex(a),end=hex(ends[a]),component="node-runtime",status=status,basis=reason,
                          evidence="drivers.json" if a == SLOW else "census.json",registry_owner="-",
                          incoming=len(inc[a]), slots=len(refs[hex(a)]["slots"]), locations=len(loc[a]),
                          family=hex(family[a]), same_references=hex(strict[a]), unresolved=misses[a],indirect=indirect[a])
    members[CTOR].update(source_size=789,raw_bytes=666,fixed_bytes=665,registry_owner="node-runtime")
    with out.open("w") as f:
        tab = csv.DictWriter(f, fieldnames=list(baseline[FAST]), delimiter="\t", lineterminator="\n", restval="-")
        tab.writeheader()
        last = 0
        for a in sorted(members):
            if not (last <= a < ends[a] == int(members[a]["end"],16)):
                raise AssertionError()
            last = ends[a]
            tab.writerow(members[a])
    print(len(members), sum(ends[a]-a for a in members), sorted(Counter(r["status"] for r in members.values()).items()))
    print(c.sha(out.read_bytes()))


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
