"""RE-001 #3906. Rebuild the distinct Parent drop reached from the tree."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(HERE.with_name("RE-001-node115-foundation-header-index")))
import verify as index

arc = index.arc
PARENT, QC = 0x51c4200, 0x51b2160
ITER = ("10dying_next", 0x51dda90, None)
TIMEOUT = ("lib..TimeoutSignature", 0x524e570, None)
RING = ("lib..TimeoutSignature", 0x51b8810, None)
index.FIELDS.update({
    PARENT: {217: arc.FREE, 263: ITER, 327: ITER, 353: TIMEOUT, 376: arc.FREE,
             442: arc.FREE, 473: RING, 497: ("lib..Qc", QC, None), 505: arc.RESUME,
             511: arc.PANIC, 517: arc.PANIC},
    QC: {98: arc.FREE, 151: ITER},
})


def locate(img):
    pc, = [p for p, (name, _) in img.functions.items() if "drop_in_place$LT$lib..Parent$GT$" in name]
    return pc


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Use verify.py [--register] with assertions enabled")
    target = arc.Image(arc.prior.target_data())
    if not (arc.digest(target.data) == arc.SHA):
        raise AssertionError()
    print("RE-001 #3906 node #115", arc.SHA, "pyelftools", arc.elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    for caller, off in [(index.TREE, 102), (index.GUARD, 56)]:
        body = target.body(caller)
        if not (body[off-1] == 0xe8 and arc.destination(body, caller, off) == PARENT):
            raise AssertionError()
        print("caller", hex(caller+off-1), body[off-1:off+4].hex(), hex(PARENT))
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    arc.OUT = Path("work/re001-header-parent")
    src, repeat, plain = map(arc.Build, ("first", "repeat", "plain"))
    sizes = [len(img.body(locate(img))) for img in (plain, src, repeat)]
    print("Parent without/with retained timeout tree drop and repeat", sizes)
    if not (sizes == [488, 521, 521] and locate(src) == locate(repeat)):
        raise AssertionError()
    seen = {PARENT: locate(src)}
    a, rec = index.scan(src, target, PARENT, seen)
    _, control = index.scan(src, target, QC, seen)
    if not (len(set(seen.values())) == len(seen)):
        raise AssertionError()
    for r in (rec, control):
        pc = seen[r["start"]]
        if not (src.body(pc) == repeat.body(pc)):
            raise AssertionError()
        if not (index.metadata(src, pc) == index.metadata(repeat, pc)):
            raise AssertionError()
        if not (all(src.fields[pc+f["offset"]] == repeat.fields[pc+f["offset"]] for f in r["relocations"])):
            raise AssertionError()
    for _, va, _ in (RING, TIMEOUT, ITER):
        pc = seen[va]
        x, y = src.body(pc), target.body(va)
        if not (len(x) == len(y) and x == repeat.body(pc)):
            raise AssertionError()
        fields = [addr-pc for addr in src.fields if pc <= addr < pc+len(x)]
        mask = {off+i for off in fields for i in range(4)}
        diffs = [i for i in range(len(x)) if x[i] != y[i] and i not in mask]
        print("helper", hex(va), len(x), "fields", fields, "outside differences", len(diffs), diffs[:10])
        if not ((not diffs) == (va == RING[1])):
            raise AssertionError()
        if va == RING[1]:
            if not (fields == [16, 34] and x[15] == 0xe9):
                raise AssertionError()
            for s, start, tree, free in [(x, pc, seen[TIMEOUT[1]], seen[arc.FREE[1]]),
                                         (y, va, TIMEOUT[1], arc.FREE[1])]:
                if not (arc.destination(s, start, 16) == tree and arc.destination(s, start, 34) == free):
                    raise AssertionError()

    binary, ev = HERE / "body.bin", HERE / "windows.json"
    result = dict(target_sha256=arc.SHA, windows=[rec], qc_control=control)
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: a}
    row = dict(id="node115-foundation-header-parent-51c4200",
               label="L1Map header parent cleanup from tree iterator, layout witness",
               component="foundation", dependency="rust-core", target="node115",
               start=PARENT, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
               source=dict(path=str(binary), encoding="binary", offset=0, body_sha256=arc.digest(a)),
               source_kind="rustc 1.95.0 drop glue with inferred signature map layout",
               boundary_basis="Complete .text FDE with two incoming direct calls and CFI check",
               evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", 0, "relocations"]))
    registry = arc.load()
    valid = [w for w in registry["windows"] if w["target"] == "node115"]
    for dest in (QC, RING[1], TIMEOUT[1], ITER[1]):
        w, = [w for w in valid if w["start"] == dest]
        if not (w["target_body_sha256"] == arc.digest(target.body(dest))):
            raise AssertionError()
        print("already registered", hex(dest), w["id"])
    overlaps = [w for w in valid if w["start"] < row["end"] and w["end"] > PARENT]
    pins = {str(k): arc.digest(v) for k, v in files.items()}
    if "--register" in sys.argv:
        if not (overlaps in ([], [row])):
            raise AssertionError([w["id"] for w in overlaps])
        for path, data in files.items():
            path.write_bytes(data)
        arc.upsert_windows([row], shard=arc.SHARD, evidence=pins)
    else:
        if not (overlaps == [row] and all(path.read_bytes() == data for path, data in files.items())):
            raise AssertionError()
        if not (all(registry["evidence_sha256"][k] == v for k, v in pins.items())):
            raise AssertionError()
    print("one rust-core FDE", len(a), "raw", rec["raw_equal_bytes"], "outside", rec["unmasked_equal_bytes"])


if __name__ == "__main__":
    main()
