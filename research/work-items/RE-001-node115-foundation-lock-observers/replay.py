"""Check both cleanup bodies reached from the #115 registered-lock drops."""
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(HERE.with_name("RE-001-node115-foundation-lock-finalizers")))
import compare as arc

TAIL, TABLE, CALLBACK = 0x5a39fb0, 0x4ecfce0, 0x5a47670
A = ("main..Observer", 0x5a50170, None)
B = ("main..Observer", 0x4e511c0, None)
FIELDS = {
    TAIL: {19: A, 151: B, 220: arc.FREE, 296: arc.FREE, 356: arc.FREE, 364: arc.RESUME,
           379: ("HashMap", TABLE, None), 396: ("boxed..Box", CALLBACK, None),
           404: arc.RESUME, 410: arc.PANIC},
    TABLE: {95: B, 205: arc.FREE},
    CALLBACK: {67: arc.FREE, 118: arc.FREE, 126: arc.RESUME},
}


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
            if not (kind == 4 and a[off-1] == 0xe8 and value == sym+add+4):
                raise AssertionError()
            if not (value in src.frames and dest in target.frames):
                raise AssertionError()
            name = name or src.functions[value][0]
        if not (tag in name):
            raise AssertionError()
        print("field", off, kind, add, name, hex(value), hex(dest), hex(ref) if ref else "")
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
        raise SystemExit("Run replay.py [--register] with assertions enabled")
    target = arc.Image(arc.prior.target_data())
    if not (arc.digest(target.data) == arc.SHA):
        raise AssertionError()
    print("RE-001 #3906 node #115", arc.SHA, "capstone", arc.capstone.__version__,
          "pyelftools", arc.elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    for caller, offsets in [(0x5a8e320, (34, 113)), (0x5a8e800, (34, 113)), (0x5a8f2e0, (81, 142))]:
        for off in offsets:
            body = target.body(caller)
            if not (body[off-1] == 0xe8 and arc.destination(body, caller, off) == TAIL):
                raise AssertionError()
            print("call", hex(caller+off-1), body[off-1:off+4].hex(), hex(TAIL))
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    arc.OUT = Path("work/re001-lock-observers")
    src, repeat, control = map(arc.Build, ("first", "repeat", "control"))

    def candidates(img):
        return sorted((n, pc) for pc, (name, n) in img.functions.items()
                      if "drop_in_place$LT$main..Tail$GT$" in name)

    print("Tail sizes, default and cold threshold 75", [n for n, _ in candidates(control)],
          [n for n, _ in candidates(src)])
    if not ([n for n, _ in candidates(control)] == [383, 533]):
        raise AssertionError()
    if not (candidates(src) == candidates(repeat)):
        raise AssertionError()
    pc, = [pc for n, pc in candidates(src) if n == 414]
    seen = {TAIL: pc}
    binary, ev = HERE / "bodies.bin", HERE / "windows.json"
    records, bodies, rows = [], bytearray(), []
    for va in (TAIL, TABLE, CALLBACK):
        a, rec = scan(src, target, va, seen)
        pc = seen[va]
        if not (a == repeat.body(pc) and metadata(src, pc) == metadata(repeat, pc)):
            raise AssertionError()
        if not (all(src.fields[pc+r["offset"]] == repeat.fields[pc+r["offset"]] for r in rec["relocations"])):
            raise AssertionError()
        if va != CALLBACK:
            rows.append(dict(id=f"node115-foundation-lock-observers-{va:x}",
                             label="Observer cleanup layout witness, " + ("lock state" if va == TAIL else "hash table"),
                             component="foundation", dependency="rust-core", target="node115",
                             start=va, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
                             source=dict(path=str(binary), encoding="binary", offset=len(bodies),
                                         body_sha256=arc.digest(a)),
                             source_kind="rustc 1.95.0 ThinLTO drop glue with inferred observer layout",
                             boundary_basis="Complete .text FDE with incoming direct call and CFI check",
                             evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", len(rows), "relocations"])))
            bodies.extend(a)
        records.append(rec)
    if not (seen[A[1]] == seen[B[1]]):
        raise AssertionError()
    print("Observer helper lengths", len(src.body(seen[A[1]])), len(target.body(A[1])), len(target.body(B[1])))
    result = dict(target_sha256=arc.SHA, windows=records[:2], callback_control=records[2])
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: bytes(bodies)}
    registry = arc.load()
    valid = [w for w in registry["windows"] if w["target"] == "node115"]
    if not (sum(w["start"] == CALLBACK for w in valid) == 1):
        raise AssertionError()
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
    print("verified two rust-core FDEs", len(bodies), "bytes, callback already counted")


if __name__ == "__main__":
    main()
