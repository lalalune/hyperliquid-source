"""Static RE-009 check: #115 FDEs that repeat a registered abci body with every relocation at the same destination."""
import argparse
import bisect
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import byte_progress
from dispatch import ROOT, Target, compare, mutations, operands, require, sha

ORIGINAL = "node115-fp-abci-state-diagnostic-quoted-duration-5615f60"
COPIES = (0x15ea310, 0x46dd3a0)
LEA_MODRM = {0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D}


def resolve(pointer):
    data = json.loads((ROOT / pointer["path"]).read_text())
    for key in pointer["pointer"]:
        data = data[key]
    return data


def destinations(target, start, size):
    native = target.body(start)
    decoded = operands(target.disassemble(start, native), start, start + size)
    return {o: (inst, va, target.relative.get(va)) for o, (inst, va) in decoded.items()}


def references(target, wanted):
    text = [s for s in target.sections if s["name"] == ".text"][0]
    data, off, base = target.data, text["offset"], text["address"]
    starts = sorted(target.fdes)
    fn = lambda va: hex(starts[bisect.bisect_right(starts, va) - 1])
    found = {w: [] for w in wanted}
    for op, size, disp in ((b"\xe8", 5, 1), (b"\xe9", 5, 1)):
        i = data.find(op, off, off + text["size"])
        while i != -1:
            va = base + i - off
            dest = va + size + struct.unpack_from("<i", data, i + disp)[0]
            if dest in found:
                found[dest].append(dict(kind="call" if op == b"\xe8" else "jmp", at=hex(va), function=fn(va)))
            i = data.find(op, i + 1, off + text["size"])
    i = data.find(b"\x8d", off, off + text["size"])
    while i != -1:
        if data[i - 1] in (0x48, 0x4C) and data[i + 1] in LEA_MODRM:
            va = base + i - 1 - off
            dest = va + 7 + struct.unpack_from("<i", data, i + 2)[0]
            if dest in found:
                found[dest].append(dict(kind="lea", at=hex(va), function=fn(va)))
        i = data.find(b"\x8d", i + 1, off + text["size"])
    for slot, dest in sorted(target.relative.items()):
        if dest in found:
            found[dest].append(dict(kind="relative_pointer", at=hex(slot)))
    return found


def audit(write):
    target = Target()
    print("node #115", sha(target.data))
    windows = byte_progress.load_registry(ROOT)["windows"]
    orig, = [w for w in windows if w["id"] == ORIGINAL]
    src = orig["source"]
    body = (ROOT / src["path"]).read_bytes()[src["offset"]:src["offset"] + src["length"]]
    require(sha(body) == src["body_sha256"], "registered source body")
    relocs = resolve(orig["relocations"])
    start0, size = orig["start"], orig["end"] - orig["start"]
    require(len(body) == size and sha(target.body(start0)) == orig["target_body_sha256"], "original window")
    print(ORIGINAL, hex(start0), size, "source", sha(body), "relocation fields", len(relocs))
    census = [s for s in sorted(target.fdes) if target.fdes[s]["end"] - s == size
              and compare(body, target.body(s), relocs)["relocation_qualified"]]
    first = destinations(target, start0, size)
    same = [s for s in census if all(
        (first[r["offset"]][2] or first[r["offset"]][1]) == (destinations(target, s, size)[r["offset"]][2] or destinations(target, s, size)[r["offset"]][1])
        for r in relocs)]
    print("relocation-qualified FDEs of this size:", [hex(s) for s in census])
    print("of those, every relocation at the same destination:", [hex(s) for s in same])
    require(same == sorted((start0,) + COPIES), "identical-destination census")
    refs = references(target, (start0,) + COPIES)
    for k, v in refs.items():
        print("references to", hex(k), [(r["kind"], r["at"], r.get("function")) for r in v])
    own = {"node115-fp-abci-quoted-duration-copy-%x" % s for s in COPIES}
    covered = [w["id"] for w in windows for s in COPIES if w["start"] < s + size and w["end"] > s and w["id"] not in own]
    print("other registered windows overlapping the copies:", covered)
    records = []
    for start in COPIES:
        native = target.body(start)
        comparison = compare(body, native, relocs)
        print(hex(start), {k: v for k, v in comparison.items() if not isinstance(v, list)})
        require(comparison["relocation_qualified"], hex(start))
        mutations(target, start, body, native, relocs)
        mine = destinations(target, start, size)
        require(set(mine) == {r["offset"] for r in relocs}, "relocation offsets")
        links = []
        for r in relocs:
            inst, va, got = mine[r["offset"]]
            _, va0, got0 = first[r["offset"]]
            require((got or va) == (got0 or va0), r)
            links.append(dict(offset=r["offset"], kind=r["kind"], instruction=hex(inst.address), effective_va=hex(va),
                              original_effective_va=hex(va0), destination=hex(got or va), via_got=bool(got)))
        print(hex(start), len(links), "relocation destinations equal to", hex(start0))
        records.append(dict(role="identical_copy", original=ORIGINAL, start=start, end=start + size,
                            target_body_sha256=sha(native), source_path=src["path"], source_offset=src["offset"],
                            source_length=size, source_body_sha256=sha(body), relocations=relocs, links=links,
                            comparison=comparison, references=refs[start]))
    result = dict(target_sha256=sha(target.data), original=ORIGINAL, census=[hex(s) for s in census],
                  identical=[hex(s) for s in same], original_references=refs[start0], records=records)
    data = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    path = HERE / "compiled.json"
    if write:
        path.write_bytes(data)
    require(path.read_bytes() == data, "compiled.json")
    print("compiled.json", sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    audit(parser.parse_args().write)
