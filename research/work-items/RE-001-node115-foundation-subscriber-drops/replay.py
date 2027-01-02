"""Static #115 sender cleanup comparison. Run from the repository root."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(HERE.with_name("RE-001-node115-foundation-header-index")))
import verify as index

arc = index.arc
TREE, GUARD, SLICE, ROW = 0x5251260, 0x51bef80, 0x57d8c40, 0x57d7ed0
SLOW = ("9drop_slow", 0x64e5b80, 0x5a8bd00)
CLOSE = ("list11Tx$LT$T$GT$5close", 0x581b8c0, None)
NEXT = ("10dying_next", 0x51e8020, None)
COMMON = {25: NEXT, 46: SLOW, 71: NEXT, 124: CLOSE}
index.FIELDS.update({
    TREE: {**COMMON, 284: SLOW, 292: ("DropGuard", GUARD, None), 300: arc.RESUME,
           306: arc.PANIC, 312: arc.PANIC},
    GUARD: {**COMMON, 279: SLOW, 287: arc.RESUME, 293: arc.PANIC},
    SLICE: {110: CLOSE, 227: SLOW, 274: SLOW, 301: ("main..Subscriber$RP$", ROW, None),
            314: arc.RESUME, 320: arc.PANIC, 326: arc.PANIC},
    ROW: {33: CLOSE, 134: SLOW, 163: SLOW, 171: arc.RESUME, 177: arc.PANIC},
})
CASES = {
    TREE: ("rust-alloc", "BTreeMap IntoIter destructor"),
    GUARD: ("rust-core", "BTreeMap unwind guard"),
    SLICE: ("rust-core", "remaining ring slice"),
    ROW: ("rust-core", "one ring row"),
}


def unique(img, tag):
    pc, = [pc for pc, (name, _) in img.functions.items() if tag in name]
    return pc


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Use replay.py [--register] with assertions enabled")
    target = arc.Image(arc.prior.target_data())
    if not (arc.digest(target.data) == arc.SHA):
        raise AssertionError()
    print("RE-001 #3906 node #115", arc.SHA, "pyelftools", arc.elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    arc.edges(target, 0x5a4e800, 0x64e72c0, 0x5a8c530)
    caller = 0x5a8c530
    x = target.body(caller)
    for off, va in [(0xbf, TREE), (0xdf, SLICE), (0xea, SLICE), (0x26c, SLICE)]:
        if not (x[off] == 0xe8 and arc.destination(x, caller, off+1) == va):
            raise AssertionError()
        print("direct", hex(caller+off), x[off:off+5].hex(), hex(va))
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    arc.OUT = Path("work/re001-subscriber-drops")
    src, repeat, single = map(arc.Build, ("first", "repeat", "single"))
    tag = "main..Subscriber$RP$$u5d$"
    sizes = [len(img.body(unique(img, tag))) for img in (single, src, repeat)]
    print("slice one unit, two units, repeat", sizes)
    if not (sizes == [116, 330, 330]):
        raise AssertionError()
    shim = unique(src, "IntoIter$LT$$u5b$u8$u3b$$u20$20$u5d$$C$main..Subscriber")
    code = src.body(shim)
    if not (len(code) == 5 and code[0] == 0xe9):
        raise AssertionError()
    tree = arc.destination(code, shim, 1)
    if not ("4drop17h" in src.functions[tree][0]):
        raise AssertionError()
    seen = {TREE: tree, SLICE: unique(src, tag)}
    binary, ev = HERE / "bodies.bin", HERE / "windows.json"
    records, bodies, rows = [], bytearray(), []
    for va, (dep, label) in CASES.items():
        a, rec = index.scan(src, target, va, seen)
        pc = seen[va]
        if not (a == repeat.body(pc) and index.metadata(src, pc) == index.metadata(repeat, pc)):
            raise AssertionError()
        if not (src.functions[pc] == repeat.functions[pc]):
            raise AssertionError()
        if not (all(src.fields[pc+r["offset"]] == repeat.fields[pc+r["offset"]] for r in rec["relocations"])):
            raise AssertionError()
        rows.append(dict(id=f"node115-foundation-subscriber-drops-{va:x}",
                         label="Bounded sender map layout witness, " + label,
                         component="foundation", dependency=dep, target="node115",
                         start=va, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
                         source=dict(path=str(binary), encoding="binary", offset=len(bodies),
                                     body_sha256=arc.digest(a)),
                         source_kind="rustc 1.95.0 ThinLTO with inferred sender value and key layout",
                         boundary_basis="Complete .text FDE with incoming direct call, CFI and LSDA checks",
                         evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", len(rows), "relocations"])))
        bodies.extend(a)
        records.append(rec)
    if not (len(set(seen.values())) == len(seen)):
        raise AssertionError()
    registry = arc.load()
    valid = [w for w in registry["windows"] if w["target"] == "node115"]
    for dest, pc in [(NEXT[1], seen[NEXT[1]]), (CLOSE[1], seen[CLOSE[1]]),
                     (SLOW[2], src.slots[seen[SLOW[1]]])]:
        w, = [w for w in valid if w["start"] == dest]
        if not (w["target_body_sha256"] == arc.digest(target.body(dest))):
            raise AssertionError()
        print("already registered", hex(dest), w["id"], "source/target", len(src.body(pc)), len(target.body(dest)))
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
