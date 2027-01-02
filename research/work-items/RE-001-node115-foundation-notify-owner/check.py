"""RE-001 #3906. Last-reference branch of the out_recver three-pointer group."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-lock-finalizers")
import compare as arc

VA = 0x5a8e8a0
FREE = arc.FREE
WRITER = ("main..Owned", 0x5a4d200, None)
FIELDS = {
    69: FREE, 129: FREE, 160: FREE, 190: FREE, 269: FREE, 290: WRITER,
    350: FREE, 384: FREE, 405: ("RawTable", 0x4ecfb90, None), 426: WRITER,
    434: arc.PANIC, 449: ("RawTable", 0x4ecfb50, None), 478: FREE, 486: arc.RESUME,
}
arc.CASES = {VA: (0x5a8ea8a, "main..Root", 0x5a56f00, 0x64e6f10,
                  "four tables with optional callback and writer", FIELDS)}


def controls(src, repeat, target, seen):
    for va, off in [(0x4ecfb90, 54), (0x4ecfb50, 49)]:
        pc = seen[va]
        a, b = src.body(pc), target.body(va)
        if not (len(a) == len(b) == off+5 and repeat.body(pc) == a):
            raise AssertionError()
        if not (a[:off] == b[:off] and a[off+4:] == b[off+4:] == b"\xc3"):
            raise AssertionError()
        for image in (src, repeat):
            if not ({k-pc for k in image.fields if pc <= k < pc+len(a)} == {off}):
                raise AssertionError()
            kind, sym, addr, add = image.fields[pc+off]
            if not ((kind, sym, add) == (9, FREE[0], -4)):
                raise AssertionError()
            if not (image.slots[seen[FREE[1]]] == addr):
                raise AssertionError()
        if not (arc.destination(a, pc, off) == seen[FREE[1]]):
            raise AssertionError()
        if not (arc.destination(b, va, off) == FREE[1]):
            raise AssertionError()
        print("control", hex(va), hex(pc), len(b), "equal outside", off, "free via", hex(FREE[1]))
    jump = seen[WRITER[1]]
    j = src.body(jump)
    if not (len(j) == 5 and j[0] == 0xe9):
        raise AssertionError()
    writer = arc.destination(j, jump, 1)
    if not ("DailyLiner" in src.functions[writer][0]):
        raise AssertionError()
    print("writer wrapper", j.hex(), "to", hex(writer), "source/target",
          len(src.body(writer)), len(target.body(WRITER[1])))


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Use check.py [--register] with assertions enabled")
    target = arc.Image(arc.prior.target_data())
    if not (arc.digest(target.data) == arc.SHA):
        raise AssertionError()
    print("RE-001 #3906 node #115", arc.SHA, "pyelftools", arc.elftools.__version__,
          "capstone", arc.capstone.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    callback = target.body(VA)[0xc2:0xd0]
    if not (callback.hex() == "488b7b784885ff7405488b07ff10"):
        raise AssertionError()
    print("callback", hex(VA+0xc2), callback.hex())
    arc.OUT = Path("work/re001-notify-owner")
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    src, repeat, control = map(arc.Build, ("first", "repeat", "control"))
    size = len(control.body(control.locate("main..Root")))
    print("plain optional DailyLiner", size)
    if not (size == 475):
        raise AssertionError()
    seen = {}
    a, rec = arc.compare(src, repeat, target, VA, seen)
    if not (len(rec["callers"]) == 4 and len(set(seen.values())) == len(seen)):
        raise AssertionError()
    controls(src, repeat, target, seen)
    binary, ev = HERE / "body.bin", HERE / "windows.json"
    result = dict(target_sha256=arc.SHA, windows=[rec])
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: a}
    row = dict(id="node115-foundation-notify-owner-5a8e8a0",
               label="out_recver shared callback and four tables, layout witness",
               component="foundation", dependency="rust-alloc", target="node115",
               start=VA, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
               source=dict(path=str(binary), encoding="binary", offset=0, body_sha256=arc.digest(a)),
               source_kind="rustc 1.95.0 ThinLTO drop glue with HashMap and DailyLiner layout witness",
               boundary_basis="Complete .text FDE with four incoming GOT references and matching CFI and LSDA",
               evidence=str(ev), relocations=dict(path=str(ev), pointer=["windows", 0, "relocations"]))
    registry = arc.load()
    overlaps = [w for w in registry["windows"] if w["target"] == "node115"
                and w["start"] < row["end"] and w["end"] > VA]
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
    print("one rust-alloc FDE", len(a), "raw", rec["raw_equal_bytes"], "outside", rec["unmasked_equal_bytes"])


if __name__ == "__main__":
    main()
