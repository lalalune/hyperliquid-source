"""Generate a placement from disjoint ELF projections, before comparing any selected body."""
from pathlib import Path
import argparse
import json
import struct
import sys

from plan import check, sha, solve

sys.path.insert(0, "tools")
from unwind_compare_115 import load_target
HERE = Path(__file__).resolve().parent
LINK = Path("research/work-items/RE-002-node115-bytes-block-link")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def encode(r):
    return (json.dumps(r, indent=2, sort_keys=True) + "\n").encode()


def source(b):
    info = json.loads((LINK / "linked-comparison.json").read_bytes())
    text = (LINK / "linked-text.bin").read_bytes()
    table = info["tables"]["first"]
    pairs = info["tables"]["pointers"][:5]
    layout = info["text_layout"]
    check(info["target_sha256"] == SHA and sha(text) == layout["sha256"] and
          text == b.body(layout["first"], layout["bytes"]) and table == 0x6403fc0 and
          [off for off, _ in pairs] == list(range(0, 40, 8)), "canonical group")
    items = {r["start"]:r for r in info["records"] + info["previously_covered"]}
    addresses, sizes, names, sources = [], [], [], []
    for offset, a in pairs:
        n = b.fdes[a]["end"] - a
        record = items[a]
        check(sha(b.body(a, n)) == record["sha256"], "canonical callback")
        addresses.append(a)
        names.append(record["builds"][0]["symbol"])
        sources.append(record["unlinked_sha256"])
        sizes.append(n)
    check(table == 0x6403fc0 and addresses[1:3] == [0x161be20, 0x161bd80], "shared conversion pair")
    return dict(table=table, addresses=addresses, sizes=sizes, names=names, sources=sources)


def project(b, anchors):
    shape = sorted([a, x["end"]-a] for a, x in b.fdes.items())
    # Select every such triple, including previously placed controls. The only
    # evidence taken from these 165 FDEs is the list of extents.
    n = dict(shape)
    roots = [a for a in n if n[a] == 30 and n.get(a-16) == 1 and n.get(a+32) == 3]
    withheld = {q for a in roots for q in (a-16, a, a+32)}
    ep = b.secs[".eh_frame"]["address"]
    hp = b.secs[".eh_frame_hdr"]["address"]
    u32 = lambda pos: struct.unpack_from("<I", b.data, pos)[0]
    ordinary = [[a, f["fde"], u32(f["fde"])+4] for a, f in b.fdes.items() if a not in withheld and f["cie"] == ep]
    layout = dict(shape=shape, ordinary=ordinary, header=hp, cie=ep, cie_bytes=b.data[ep:ep+4+u32(ep)].hex())
    check(b.secs[".eh_frame"]["offset"] == ep and b.secs[".eh_frame_hdr"]["offset"] == hp, "frame mapping")
    # The only dynamic addresses retained for the table search are references
    # to the two disjoint, separately source-linked conversions.
    vec, buf = anchors["addresses"][1:3]
    s = b.secs[".rela.dyn"]
    relocs = b.data[s["offset"]:s["offset"] + s["size"]]
    pairs = {a:v for a, k, v in struct.iter_unpack("<QQq", relocs) if k == 8 and v in (vec, buf)}
    slots = {p-8 for p, v in pairs.items() if v == vec and pairs.get(p+8) == buf}
    check(len(slots) == 56 and len(pairs) == 112 and anchors["table"] in slots, "two exterior pointers")
    slots.remove(anchors["table"])
    return layout, sorted(slots)


def prediction(b):
    check(sha(b.data) == SHA, "node digest")
    compiled = json.loads((HERE / "compiler.json").read_bytes())
    anchors = source(b)
    layout, slots = project(b, anchors)
    plan = solve(compiled, layout, anchors, slots)
    plan.update(target_sha256=SHA, anchors=anchors, shape_sha256=sha(encode(layout["shape"])),
                exterior_sha256=sha(encode(sorted(layout["ordinary"]))), slots_sha256=sha(encode(slots)))
    return plan


if __name__ == "__main__":
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--export", type=Path)
    args = ap.parse_args()
    plan = prediction(load_target())
    blob = encode(plan)
    if args.export:
        with args.export.open("xb") as f:
            f.write(blob)
    else:
        check(blob == (HERE / "prediction.json").read_bytes(), "placement changed")
    print(SHA)
    print("shapes", plan["shape_sha256"], "ordered tables", plan["slots_sha256"])
    print("prediction", plan["leaves"], plan["tables"], sha(blob))
