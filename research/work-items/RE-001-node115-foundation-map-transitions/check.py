"""RE-001 #3906. Node #115 collection arms of two 20-byte-key map inserts."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-header-index")
import verify as index

arc = index.arc
arc.OUT = Path("work/re001-map-transitions")
DEMOTE, PROMOTE, SENDERS = 0x5ba6080, 0x515e5f0, 0x5156af0
CASES = {
    DEMOTE: (0x4dd8960, 0x4dd8a28, 769, "SpecFromIter", "Vec from tree, 36-byte value"),
    PROMOTE: (0x4dd8960, 0x4dd8b4a, 399, "BTreeMap", "tree from deque, 36-byte value"),
    SENDERS: (0x4dd6a10, 0x4dd6bdc, 472, "BTreeMap", "tree from deque, sender and eight bytes"),
}
NEXT = ("10dying_next", 0x51e3660, None)
MALLOC = ("_rjem_malloc", 0x64df480, 0x6355830)
ERROR = ("handle_alloc_error", 0x64df490, 0x141e251)
DROP = ("drop_in_place", 0x51b6560, None)
index.FIELDS.update({
    DEMOTE: {47: ("handle_error", 0x64df498, 0x141e264), 69: MALLOC,
             295: NEXT, 503: NEXT, 575: ("do_reserve_and_handle", 0x5963a10, None),
             617: NEXT, 633: arc.PANIC, 663: NEXT, 682: arc.PANIC, 712: arc.FREE,
             720: arc.RESUME, 743: NEXT, 759: arc.RESUME, 765: arc.PANIC},
    PROMOTE: {45: ("SpecFromIter", 0x5b831a0, None), 100: MALLOC,
              203: ("bulk_push", 0x4ce1b10, None), 264: arc.FREE,
              309: ("insertion_sort_shift_left", 0x53e72b0, None), 330: ERROR,
              349: ("driftsort_main", 0x64e53a8, 0x4f39580),
              387: arc.FREE, 395: arc.RESUME},
    SENDERS: {45: ("SpecFromIter", 0x5b971b0, None), 110: MALLOC,
              225: ("bulk_push", 0x4cc44d0, None), 269: ("4drop", 0x5b4ca90, None),
              300: arc.FREE, 339: ("insertion_sort_shift_left", 0x53f07c0, None),
              360: ERROR, 373: ("driftsort_main", 0x64eba80, 0x4f3c700),
              391: DROP, 399: arc.PANIC, 433: arc.FREE, 441: arc.RESUME,
              454: DROP, 462: arc.RESUME, 468: arc.PANIC},
})


def locate(src, kind, length):
    pc, = [a for a, (name, n) in src.functions.items()
           if n == length and "9from_iter" in name and kind in name]
    return pc


def helpers(src, target, seen):
    for dest, addr in sorted(seen.items()):
        if dest in CASES or dest == arc.RESUME[1]:
            continue
        if dest in target.slots:
            addr, dest = src.slots[addr], target.slots[dest]
        a, b = src.body(addr), target.body(dest)
        print("callee", hex(dest), len(a), len(b), arc.digest(a), arc.digest(b))
        if len(a) == len(b):
            offsets = sorted(k-addr for k in src.fields if addr <= k < addr+len(a))
            mask = {o+i for o in offsets for i in range(4)}
            diffs = [i for i in range(len(a)) if i not in mask and a[i] != b[i]]
            print("  fields", offsets, "outside differences", len(diffs), diffs[:6])


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("check.py [--register] requires assertions")
    target = arc.Image(arc.prior.target_data())
    if not (arc.digest(target.data) == arc.SHA):
        raise AssertionError()
    print("node115", arc.SHA, "pyelftools", arc.elftools.__version__, "capstone", arc.capstone.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    src, repeat, control = map(arc.Build, ("first", "repeat", "control"))
    if not (src.data == repeat.data):
        raise AssertionError()
    print("two equal builds", arc.digest(src.data), "control", arc.digest(control.data))
    seen = {}
    binary, ev = HERE / "bodies.bin", HERE / "windows.json"
    records, bodies, rows = [], bytearray(), []
    md = arc.capstone.Cs(arc.capstone.CS_ARCH_X86, arc.capstone.CS_MODE_64)
    for va, (parent, call, size, kind, label) in CASES.items():
        ins = list(md.disasm(target.body(parent)[:call-parent+5], parent))[-1]
        if not (ins.address == call and ins.bytes[0] == 0xe8):
            raise AssertionError()
        if not (arc.destination(ins.bytes, call, 1) == va):
            raise AssertionError()
        print("caller", hex(parent), hex(call), target.read(call-20, 25).hex())
        pc = seen[va] = locate(src, kind, size)
        if va != DEMOTE:
            old = locate(control, kind, size-1)
            shift = 348 if va == PROMOTE else 372
            rel, symbol, _, add = control.fields[old+shift]
            if not ((rel, add) == (4, -4) and "driftsort_main" in symbol):
                raise AssertionError()
            if not (control.body(old)[shift-1] == 0xe8):
                raise AssertionError()
            print("local sort control", size-1, shift, symbol, arc.digest(control.body(old)))
        a, rec = index.scan(src, target, va, seen)
        rec.update(caller=parent, call=call, symbol=src.functions[pc][0])
        rows.append(dict(id=f"node115-foundation-map-transitions-{va:x}",
                         label=label + ", 20-byte key layout witness",
                         component="foundation", dependency="rust-alloc", target="node115",
                         start=va, end=va+size, target_body_sha256=rec["target_body_sha256"],
                         source=dict(path=str(binary), encoding="binary", offset=len(bodies),
                                     body_sha256=arc.digest(a)),
                         source_kind="rustc 1.95.0 ThinLTO alloc collection with layout witnesses",
                         boundary_basis="Complete .text FDE, decoded insert caller, CFI and LSDA",
                         evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", len(rows), "relocations"])))
        bodies.extend(a)
        records.append(rec)
    if not (len(set(seen.values())) == len(seen)):
        raise AssertionError()
    helpers(src, target, seen)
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
    print("three FDEs", len(bodies), "raw", sum(r["raw_equal_bytes"] for r in records),
          "outside", sum(r["unmasked_equal_bytes"] for r in records))


if __name__ == "__main__":
    main()
