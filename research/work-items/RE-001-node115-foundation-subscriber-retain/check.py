"""Static replay of the foundation subscriber retain and tree demotion on #115."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-header-index")
import verify as index

arc = index.arc
arc.OUT = Path("work/re001-subscriber-retain")
RETAIN, COLLECT = 0x4de2560, 0x5b6ebc0
CLEAN, ROWS, ROW = 0x5b11fc0, 0x5b4ca90, 0x5b0d620
RING, NEXT = 0x57f1880, 0x5151e00
TREE = ("IntoIter", 0x5251260, None)
SLOW = ("9drop_slow", 0x64e5b80, 0x5a8bd00)
VECTOR = ("SpecFromIter", COLLECT, None)
EXTRACT = ("ExtractIf", NEXT, None)
index.FIELDS.update({
    CLEAN: {8: ("9drop_rows", ROWS, None), 43: arc.FREE, 82: arc.FREE, 90: arc.RESUME},
    ROWS: {113: ("list11Tx$LT$T$GT$5close", 0x581b8c0, None),
           226: SLOW, 272: SLOW, 301: ("main..Subscriber$RP$$GT$", ROW, None),
           314: arc.RESUME, 320: arc.PANIC, 326: arc.PANIC},
    ROW: {33: ("list11Tx$LT$T$GT$5close", 0x581b8c0, None),
          134: SLOW, 163: SLOW, 171: arc.RESUME, 177: arc.PANIC},
    RETAIN: {163: ("10retain_mut", RING, None), 327: VECTOR, 443: TREE,
             585: EXTRACT, 612: SLOW, 647: EXTRACT,
             725: ("list11Tx$LT$T$GT$5close", 0x581b8c0, None),
             1009: VECTOR, 1124: TREE, 1210: arc.RESUME, 1236: SLOW,
             1244: arc.RESUME, 1250: arc.PANIC},
    COLLECT: {54: ("handle_error", 0x64df498, 0x141e264),
              76: ("_rjem_malloc", 0x64df480, 0x6355830),
              295: ("10dying_next", 0x51e8020, None), 407: TREE,
              467: ("do_reserve_and_handle", 0x5963a10, None),
              498: TREE, 506: arc.PANIC, 529: TREE,
              539: ("drop_in_place", 0x5b11fc0, None), 547: arc.PANIC,
              558: TREE, 566: arc.RESUME, 572: arc.PANIC},
})


def locate(src, tag):
    pc, = [pc for pc, (name, _) in src.functions.items() if tag in name]
    return pc


def compare_helpers(src, target, seen):
    # These are previously registered. Check the contents and record open edges.
    for va in (RING, NEXT, 0x5251260, 0x581b8c0, 0x51e8020, 0x5963a10, 0x5b11fc0, 0x5a8bd00):
        pc = src.slots[seen[SLOW[1]]] if va == SLOW[2] else seen[va]
        a, b = src.body(pc), target.body(va)
        print("helper", hex(va), "source/target", len(a), len(b), arc.digest(a), arc.digest(b))
        if len(a) != len(b):
            if not (va not in (RING, NEXT)):
                raise AssertionError()
            continue
        fields = sorted(x-pc for x in src.fields if pc <= x < pc+len(a))
        mask = {x+i for x in fields for i in range(4)}
        diff = [i for i in range(len(a)) if a[i] != b[i] and i not in mask]
        c, l = index.metadata(src, pc)
        tc, tl = index.metadata(target, va)
        print("fields", fields, "outside differences", len(diff), diff[:5],
              "cfi without padding", c.rstrip(b"\0") == tc.rstrip(b"\0"), "lsda", l == tl)
        if va in (RING, NEXT):
            if not (not diff and (c, l) == (tc, tl)):
                raise AssertionError()
            expected = ({261: 0x64dfb50, 655: 0x4d37710} if va == NEXT else {
                93: 0x64dfb50, 645: 0x64dfb50, 1163: 0x57d8c40, 1191: 0x57d8c40,
                1198: 0x457ee0, 1205: 0x64b0d08, 1216: 0x64df730,
                1230: 0x57d8c40, 1238: 0x63f0a50, 1244: 0x64df4c0})
            if not (fields == sorted(expected)):
                raise AssertionError()
            for off, dest in expected.items():
                if not (arc.destination(b, va, off) == dest):
                    raise AssertionError()
                value = arc.destination(a, pc, off)
                if not (seen.setdefault(dest, value) == value):
                    raise AssertionError()
                print("control operand", off, src.fields[pc+off][1], hex(value), hex(dest))


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Run check.py [--register] with assertions enabled")
    target = arc.Image(arc.prior.target_data())
    if not (arc.digest(target.data) == arc.SHA):
        raise AssertionError()
    print("RE-001 #3906 node #115", arc.SHA, "pyelftools", arc.elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    for caller, pc, dest in ((0x4f28c80, 0x4f29497, 0x4fccd50), (0x4fccd50, 0x4fccf02, RETAIN)):
        b = target.body(caller)
        off = pc - caller
        if not (b[off] == 0xe8 and arc.destination(b, caller, off+1) == dest):
            raise AssertionError()
        print("direct", hex(pc), b[off-22:off+5].hex(), hex(dest))
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    src, repeat, scalar, wide = map(arc.Build, ("first", "repeat", "scalar", "wide"))
    if not (src.data == repeat.data):
        raise AssertionError()
    print("two equal linked images", arc.digest(src.data))
    for tag, lengths in (("6retain17", [1254]*3), ("SpecFromIter", [558, 576, 576])):
        variants = [img.body(locate(img, tag)) for img in (scalar, src, wide)]
        print(tag, "scalar, byte array, word array", list(map(len, variants)))
        if not (list(map(len, variants)) == lengths and variants[1] == variants[2]):
            raise AssertionError()
    seen = {RETAIN: locate(src, "6retain17")}
    separate = {CLEAN: locate(src, "7release17")}
    print("separate allocation guard control")
    index.scan(src, target, CLEAN, separate)
    seen[ROWS] = separate[ROWS]
    binary, ev = HERE / "bodies.bin", HERE / "windows.json"
    records, bodies, rows = [], bytearray(), []
    for va, end, label in ((RETAIN, 0x4de2a46, "L1Map retain with exclusion set"),
                           (COLLECT, 0x5b6ee00, "Vec from BTreeMap IntoIter on demotion"),
                           (ROWS, 0x5b4cbda, "Vec initialized row destruction"),
                           (ROW, 0x5b0d6d5, "Vec unwind row drop, same destinations as 0x57d7ed0")):
        a, rec = index.scan(src, target, va, seen)
        if not (rec["end"] == end):
            raise AssertionError()
        pc = seen[va]
        c, l = index.metadata(src, pc)
        tc, tl = index.metadata(target, va)
        if not (l == tl and c.rstrip(b"\0") == tc.rstrip(b"\0")):
            raise AssertionError()
        if va == ROW:
            twin = 0x57d7ed0
            b, other = target.body(va), target.body(twin)
            offsets = index.FIELDS[va]
            mask = {o+i for o in offsets for i in range(4)}
            if not (len(b) == len(other) and all(x == y or i in mask for i, (x,y) in enumerate(zip(b, other)))):
                raise AssertionError()
            for off, (_, dest, _) in offsets.items():
                if not (arc.destination(other, twin, off) == dest):
                    raise AssertionError()
            print("row twin", hex(twin), arc.digest(other), "all five destinations equal")
        rows.append(dict(id=f"node115-foundation-subscriber-retain-{va:x}",
                         label=label + ", bounded sender layout witness",
                         component="foundation", target="node115",
                         start=va, end=end, target_body_sha256=rec["target_body_sha256"],
                         source=dict(path=str(binary), encoding="binary", offset=len(bodies),
                                     body_sha256=arc.digest(a)),
                         source_kind="rustc 1.95.0 ThinLTO with node115-base L1Map and inferred sender layout",
                         boundary_basis="Complete .text FDE with direct caller, CFI and LSDA checks",
                         evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", len(rows), "relocations"])))
        if va in (COLLECT, ROWS):
            rows[-1]["dependency"] = "rust-alloc"
        if va == ROW:
            rows[-1]["dependency"] = "rust-core"
        bodies.extend(a)
        records.append(rec)
    if not (seen[COLLECT] == locate(src, "SpecFromIter")):
        raise AssertionError()
    if not (seen[CLEAN] != separate[CLEAN]):
        raise AssertionError()
    if not (all(seen.get(k, v) == v for k,v in separate.items() if k != CLEAN)):
        raise AssertionError()
    compare_helpers(src, target, seen)
    if not (len(set(seen.values())) == len(seen)):
        raise AssertionError()
    registry = arc.load()
    valid = [w for w in registry["windows"] if w["target"] == "node115"]
    result = dict(target_sha256=arc.SHA, windows=records)
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: bytes(bodies)}
    overlaps = [w for w in valid if any(w["start"] < r["end"] and w["end"] > r["start"] for r in rows)]
    pins = {str(k): arc.digest(v) for k, v in files.items()}
    if "--register" in sys.argv:
        if not (all(w in rows for w in overlaps)):
            raise AssertionError([w["id"] for w in overlaps])
        for path, data in files.items():
            path.write_bytes(data)
        arc.upsert_windows(rows, shard=arc.SHARD, evidence=pins)
    else:
        if not (sorted(overlaps, key=lambda w: w["id"]) == sorted(rows, key=lambda w: w["id"])):
            raise AssertionError()
        if not (all(path.read_bytes() == data for path, data in files.items())):
            raise AssertionError()
        if not (all(registry["evidence_sha256"][k] == v for k, v in pins.items())):
            raise AssertionError()
    print("four FDEs", len(bodies), "raw", sum(r["raw_equal_bytes"] for r in records),
          "outside", sum(r["unmasked_equal_bytes"] for r in records))


if __name__ == "__main__":
    main()
