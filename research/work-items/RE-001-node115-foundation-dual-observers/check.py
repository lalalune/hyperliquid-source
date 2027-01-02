"""RE-001 #3906, last-reference paths shared by out_recver and node_ip_updater."""
import json
import subprocess
from pathlib import Path
import sys

sys.path.insert(0, "research/work-items/RE-001-node115-foundation-lock-finalizers")
import compare as arc

ITER = ("IntoIter", 0x5251260, None)
SLICE = ("main..Subscriber", 0x57d8c40, None)
SET_NEXT = ("10dying_next", 0x51dc470, None)
MAP_NEXT = ("10dying_next", 0x51ded00, None)
SET = ("BTreeMap", 0x5242510, None)
OTHER = ("BTreeMap", 0x5247710, None)
STATE = ("main..State", 0x5a5b1e0, None)
WRITER = ("DailyLiner", 0x5a4d200, None)
FREE, LOCK, TAIL, PANIC = arc.FREE, arc.LOCK, arc.TAIL, arc.PANIC
CASES = {
    0x5a8c530: (0x5a8c863, "main..Subs$GT$", 0x5a4e800, 0x64e72c0, "sender map and set", {
        192: ITER, 224: SLICE, 235: SLICE, 270: FREE, 391: SET_NEXT, 420: FREE,
        433: LOCK, 445: TAIL, 457: TAIL, 533: FREE, 542: WRITER, 582: FREE,
        621: SLICE, 656: FREE, 664: PANIC, 679: SET, 687: PANIC, 726: FREE,
        739: LOCK, 751: TAIL, 763: TAIL, 772: STATE, 801: FREE, 809: arc.RESUME, 815: PANIC,
    }),
    0x5a8ca60: (0x5a8cdaf, "main..Routes", 0x5a4e800, 0x64e6f20, "24-byte ring and three trees", {
        133: FREE, 183: MAP_NEXT, 311: SET_NEXT, 439: SET_NEXT, 459: OTHER,
        480: FREE, 493: LOCK, 505: TAIL, 517: TAIL, 593: FREE, 602: WRITER,
        640: FREE, 693: SET, 715: SET, 727: OTHER, 748: FREE, 761: LOCK,
        773: TAIL, 785: TAIL, 794: STATE, 823: FREE, 831: arc.RESUME, 837: PANIC, 843: PANIC,
    }),
}


def diagnostics(source, control, target, va, rec):
    _, tag, _, slot, _, fields = CASES[va]
    if not (len(arc.edges(target, 0x5a3be70, slot, va)) == (3 if va == 0x5a8c530 else 5)):
        raise AssertionError()
    pc = control.locate(tag)
    a, b = control.body(pc), target.body(va)
    if not ({k-pc for k in control.fields if pc <= k < pc+len(a)} == set(fields)):
        raise AssertionError()
    mask = {i+j for i in fields for j in range(4)}
    diff = [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if i not in mask and x != y]
    print("extra writer word", len(a), "differences outside fields", diff)
    if not (diff and diff[0] == (17 if va == 0x5a8c530 else 15)):
        raise AssertionError()
    for row in {r["target_function"]: r for r in rec["bindings"]}.values():
        if row["source_target_lengths"] is None:
            continue
        left, right = row["source_function"], row["target_function"]
        a, b = source.body(left), target.body(right)
        if len(a) == len(b):
            mask = {i-left+j for i in source.fields if left <= i < left+len(a) for j in range(4)}
            diff = [i for i, (x, y) in enumerate(zip(a, b)) if i not in mask and x != y]
            print("helper diagnostic only", hex(right), "same extent", len(a), "outside-field differences", len(diff), "first", diff[:8])


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Run check.py [--register] with assertions enabled")
    print("RE-001 #3906 node #115", arc.SHA, "capstone", arc.capstone.__version__, "pyelftools", arc.elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    target = arc.Image(arc.prior.target_data())
    if not (arc.digest(target.data) == arc.SHA):
        raise AssertionError()
    subprocess.run(["bash", str(arc.HERE / "build.sh")], check=True)
    src, repeat, control = map(arc.Build, ("first", "repeat", "control"))
    seen, records, rows, bodies = {}, [], [], bytearray()
    binary, ev = arc.HERE / "bodies.bin", arc.HERE / "windows.json"
    for va in CASES:
        a, rec = arc.compare(src, repeat, target, va, seen)
        pc = src.locate(CASES[va][1])
        if not (src.functions[pc] == repeat.functions[pc]):
            raise AssertionError()
        if not (target.frames[va]["end"] == rec["end"]):
            raise AssertionError()
        if not ({k-pc for k in repeat.fields if pc <= k < pc+len(a)} == set(CASES[va][-1])):
            raise AssertionError()
        diagnostics(src, control, target, va, rec)
        rows.append(dict(id=f"node115-foundation-dual-observers-{va:x}",
                         label=f"Arc::drop_slow layout witness, {CASES[va][4]}",
                         component="foundation", dependency="rust-alloc", target="node115",
                         start=va, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
                         source=dict(path=str(binary), encoding="binary", offset=len(bodies),
                                     body_sha256=arc.digest(a)),
                         source_kind="rustc 1.95.0 ThinLTO Arc finalizer, inferred payload layout",
                         boundary_basis="Complete .text FDE, caller GOT and LSDA checked",
                         evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", len(records), "relocations"])))
        records.append(rec)
        bodies.extend(a)
    if not (len(set(seen.values())) == len(seen)):
        raise AssertionError()
    if not (all(len(w["bindings"]) == len(w["relocations"]) for w in records)):
        raise AssertionError()
    result = dict(target_sha256=arc.SHA, windows=records)
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: bytes(bodies)}
    pins = {str(path): arc.digest(data) for path, data in files.items()}
    registry = arc.load()
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and any(w["start"] < r["end"] and w["end"] > r["start"] for r in rows)]
    if "--register" in sys.argv:
        if not (all(any(all(w[k] == r[k] for k in ("id", "component", "start", "end",
                                                    "target_body_sha256", "evidence"))
                       for r in rows) for w in overlaps)):
            raise AssertionError([w["id"] for w in overlaps])
        for path, data in files.items():
            path.write_bytes(data)
        arc.upsert_windows(rows, shard=arc.SHARD, evidence=pins)
    else:
        if not (sorted(overlaps, key=lambda w: w["start"]) == rows):
            raise AssertionError()
        if not (all(path.read_bytes() == data for path, data in files.items())):
            raise AssertionError()
        if not (all(registry["evidence_sha256"][key] == val for key, val in pins.items())):
            raise AssertionError()
    print("verified", len(rows), "rust-alloc FDEs", len(bodies), "bytes",
          sum(r["raw_equal_bytes"] for r in records), "raw",
          sum(r["unmasked_equal_bytes"] for r in records), "outside")


if __name__ == "__main__":
    here = Path(__file__).resolve().parent.relative_to(Path.cwd())
    arc.HERE, arc.OUT, arc.CASES = here, Path("work/re001-dual-observers"), CASES
    main()
