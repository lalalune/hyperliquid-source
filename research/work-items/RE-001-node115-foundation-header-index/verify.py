"""RE-001 #3906. Follow the two arms of the lock's L1Map drop on #115."""
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-lock-finalizers")
import compare as arc

INDEX, RING, TREE = 0x5a44620, 0x585c920, 0x52514e0
SLICE, PAIR, GUARD = 0x57d9b70, 0x57d9340, 0x51bf770
A = ("main..Parent", 0x57e26f0, None)
B = ("main..Parent", 0x51c4200, None)
ROW = ("main..Header$RP$$GT$", PAIR, None)
NEXT = ("10dying_next", 0x51e6650, None)
LABELS = {INDEX: "digest vector and L1Map", SLICE: "remaining ring slice", PAIR: "ring pair"}
FIELDS = {
    INDEX: {32: arc.FREE, 115: ("VecDeque", RING, None), 148: arc.FREE,
            177: ("IntoIter", TREE, None), 214: arc.FREE, 222: arc.RESUME},
    RING: {90: arc.FREE, 115: A, 174: A, 256: ROW, 267: arc.PANIC, 304: ROW,
           320: ("main..Header$RP$$u5d$", SLICE, None), 328: arc.RESUME,
           334: arc.PANIC, 340: arc.PANIC},
    SLICE: {24: arc.FREE, 46: A, 128: ROW, 141: arc.RESUME, 147: arc.PANIC},
    PAIR: {28: arc.FREE, 41: A},
    TREE: {21: NEXT, 40: arc.FREE, 102: B, 113: NEXT, 145: ("DropGuard", GUARD, None),
           153: arc.RESUME, 159: arc.PANIC},
    GUARD: {21: NEXT, 40: arc.FREE, 56: B, 67: NEXT},
}

# FDE and relocation checks adapted from the sibling lock-observers packet.
def metadata(img, pc):
    f = img.frames[pc]
    if f["lsda"]:
        return arc.unwind(img, pc)
    if not (img.read(f["fde"]+16, 1) == b"\0"):
        raise AssertionError()
    n, = struct.unpack("<I", img.read(f["fde"], 4))
    return img.read(f["fde"]+17, n-13), b""


def scan(src, target, va, seen):
    pc = seen[va]
    a, b = src.body(pc), target.body(va)
    if not (src.functions[pc][1] == len(a) == len(b)):
        raise AssertionError()
    for image, start in ((src, pc), (target, va)):
        text = arc.ELFFile(arc.BytesIO(image.data)).get_section_by_name(".text")
        if not (text["sh_addr"] <= start < start+len(b) <= text["sh_addr"]+text["sh_size"]):
            raise AssertionError()
    c, l = metadata(src, pc)
    tc, tl = metadata(target, va)
    if not (l == tl and c.rstrip(b"\0") == tc.rstrip(b"\0")):
        raise AssertionError()
    print(hex(va), hex(va+len(b)), hex(pc), src.functions[pc][0], arc.digest(a))
    print("FDE", hex(target.frames[va]["fde"]), "CFI target/source", tc.hex(), c.hex(), "LSDA", l.hex())
    mask, rels, bindings = set(), [], []
    if not (set(FIELDS[va]) == {addr-pc for addr in src.fields if pc <= addr < pc+len(a)}):
        raise AssertionError()
    for off, (tag, dest, ref) in FIELDS[va].items():
        kind, name, sym, add = src.fields[pc+off]
        value = arc.destination(a, pc, off)
        if not (arc.destination(b, va, off) == dest and seen.setdefault(dest, value) == value):
            raise AssertionError()
        if ref is not None:
            if not (kind == 9 and add == -4 and src.slots[value] == sym and target.slots[dest] == ref):
                raise AssertionError()
            if not (sym in src.frames and ref in target.frames):
                raise AssertionError()
        elif tag == "_Unwind_Resume":
            if not (kind == 4 and add == -4):
                raise AssertionError()
            for img, addr in ((src, value), (target, dest)):
                j = img.read(addr, 6)
                if not (j[:2] == b"\xff\x25" and img.plt[arc.destination(j, addr, 2)] == tag):
                    raise AssertionError()
        else:
            if not (kind == 4 and a[off-1] == (0xe9 if (va, off) == (PAIR, 41) else 0xe8) and value == sym+add+4):
                raise AssertionError()
            if not (value in src.frames and dest in target.frames):
                raise AssertionError()
            name = name or src.functions[value][0]
        if not (tag in name):
            raise AssertionError()
        print("field", off, kind, add, name, hex(value), hex(dest), hex(ref) if ref else "-")
        rels.append(dict(offset=off, width=4, kind=kind, addend=add))
        bindings.append(dict(symbol=name, source=value, target=dest, relative_addend=ref))
        mask.update(range(off, off+4))

    def accepts(x):
        return (len(x) == len(a) and all(t == a[i] for i, t in enumerate(x) if i not in mask)
                and all(arc.destination(x, va, i) == row[1] for i, row in FIELDS[va].items()))

    if not (accepts(b) and not accepts(b[1:]) and not accepts(b+b"\x00")):
        raise AssertionError()
    for i in range(len(b)):
        bad = bytearray(b)
        bad[i] ^= 1
        if not (not accepts(bad)):
            raise AssertionError()
    raw = sum(x == y for x, y in zip(a, b))
    print("raw", raw, "of", len(a), "outside", len(a)-len(mask), "flips rejected", len(a))
    return a, dict(start=va, end=va+len(a), source_body_sha256=arc.digest(a),
                   target_body_sha256=arc.digest(b), raw_equal_bytes=raw,
                   unmasked_equal_bytes=len(a)-len(mask), relocations=rels, bindings=bindings)


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Use verify.py [--register] with assertions enabled")
    target = arc.Image(arc.prior.target_data())
    if not (arc.digest(target.data) == arc.SHA):
        raise AssertionError()
    print("RE-001 #3906 node #115", arc.SHA, "pyelftools", arc.elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    caller = 0x5a8e320
    body = target.body(caller)
    if not (body[7:12] == bytes.fromhex("488d7b18e8")):
        raise AssertionError()
    if not (arc.destination(body, caller, 12) == INDEX):
        raise AssertionError()
    print("caller", hex(caller+11), body[7:16].hex(), hex(INDEX))
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    arc.OUT = Path("work/re001-header-index")
    src, repeat, plain = map(arc.Build, ("first", "repeat", "plain"))

    def index(img):
        pc, = [p for p, (name, _) in img.functions.items() if "drop_in_place$LT$main..Index$GT$" in name]
        return pc

    if not (index(src) == index(repeat)):
        raise AssertionError()
    sizes = [len(img.body(index(img))) for img in (plain, src)]
    print("Index without/with retained tree iterator", sizes)
    if not (sizes == [140, 226]):
        raise AssertionError()
    seen = {INDEX: index(src)}
    binary, ev = HERE / "bodies.bin", HERE / "windows.json"
    records, controls, bodies, rows = [], [], bytearray(), []
    for va in FIELDS:
        a, rec = scan(src, target, va, seen)
        pc = seen[va]
        if not (a == repeat.body(pc) and metadata(src, pc) == metadata(repeat, pc)):
            raise AssertionError()
        if not (src.functions[pc] == repeat.functions[pc]):
            raise AssertionError()
        if not (all(src.fields[pc+r["offset"]] == repeat.fields[pc+r["offset"]] for r in rec["relocations"])):
            raise AssertionError()
        if va not in LABELS:
            controls.append(rec)
            continue
        rows.append(dict(id=f"node115-foundation-header-index-{va:x}",
                         label="Header index cleanup layout witness, " + LABELS[va],
                         component="foundation", dependency="rust-core", target="node115",
                         start=va, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
                         source=dict(path=str(binary), encoding="binary", offset=len(bodies),
                                     body_sha256=arc.digest(a)),
                         source_kind="rustc 1.95.0 ThinLTO drop glue with inferred header layout",
                         boundary_basis="Complete .text FDE with incoming direct call and CFI check",
                         evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", len(rows), "relocations"])))
        bodies.extend(a)
        records.append(rec)
    for _, dest, _ in (A, B, NEXT):
        print("unmatched helper", hex(dest), "source/target", len(src.body(seen[dest])), len(target.body(dest)))
    result = dict(target_sha256=arc.SHA, windows=records, registered_controls=controls)
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: bytes(bodies)}
    registry = arc.load()
    valid = [w for w in registry["windows"] if w["target"] == "node115"]
    for r in controls:
        w, = [w for w in valid if w["start"] == r["start"]]
        if not (w["end"] == r["end"] and w["target_body_sha256"] == r["target_body_sha256"]):
            raise AssertionError()
        print("already counted", hex(r["start"]), w["id"])
    overlaps = [w for w in valid if any(w["start"] < r["end"] and w["end"] > r["start"] for r in rows)]
    pins = {str(k): arc.digest(v) for k, v in files.items()}
    if "--register" in sys.argv:
        if not (all(w in rows for w in overlaps)):
            raise AssertionError([w["id"] for w in overlaps])
        for path, data in files.items():
            path.write_bytes(data)
        arc.upsert_windows(rows, shard=arc.SHARD, evidence=pins)
    else:
        if not (sorted(overlaps, key=lambda w: -w["start"]) == rows):
            raise AssertionError()
        if not (all(path.read_bytes() == data for path, data in files.items())):
            raise AssertionError()
        if not (all(registry["evidence_sha256"][k] == v for k, v in pins.items())):
            raise AssertionError()
    print("three rust-core FDEs", len(bodies), "raw", sum(r["raw_equal_bytes"] for r in records),
          "outside", sum(r["unmasked_equal_bytes"] for r in records))


if __name__ == "__main__":
    main()
