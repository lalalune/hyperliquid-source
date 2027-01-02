"""RE-001 #3906. Verify the out_recver receiver and counter teardown."""
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-foundation-header-index")
import verify as index

arc = index.arc
VA = 0x5a572a0
NOTIFY = ("NotifyGuard14notify_waiters", 0x64e01e8, 0x5ce57c0)
POP = ("3pop17", 0x5819d10, None)
MSG = ("up..Message", 0x5a4cfe0, None)
CHANNEL = ("9drop_slow", 0x64e72e0, 0x5a8cf40)
COUNT = ("9drop_slow", 0x64e6eb0, 0x5a8c0f0)
ABORT = ("process5abort", 0x64e02e8, 0x5c9b050)
LOCK = ("RawMutex9lock_slow", 0x64e01f8, 0x5bb59d0)
GUARD = ("5drain", 0x5a472b0, None)
index.FIELDS[VA] = {
    109: NOTIFY, 250: POP, 284: MSG, 314: POP, 344: MSG, 366: CHANNEL,
    406: COUNT, 430: ABORT, 444: LOCK, 476: GUARD, 493: CHANNEL,
    521: COUNT, 529: arc.RESUME, 535: arc.PANIC, 541: arc.PANIC,
}


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Use check.py [--register] with assertions enabled")
    target = arc.Image(arc.prior.target_data())
    if not (arc.digest(target.data) == arc.SHA and target.frames[VA]["end"] == 0x5a574c1):
        raise AssertionError()
    print("RE-001 #3906 node #115", arc.SHA, "pyelftools", arc.elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    caller = 0x5a5cd10
    b = target.body(caller)
    for off in (0x1a, 0x30):
        if not (b[off] == 0xe8 and arc.destination(b, caller, off+1) == VA):
            raise AssertionError()
        print("direct", hex(caller+off), b[off:off+5].hex(), hex(VA))
    subprocess.run(["bash", str(HERE / "build.sh")], check=True)
    arc.OUT = Path("work/re001-out-receiver")
    src, repeat = map(arc.Build, ("first", "repeat"))
    tag = "drop_in_place$LT$main..Receiver$GT$"
    elf = arc.ELFFile(arc.BytesIO((arc.OUT / "plain").read_bytes()))
    size, = [s["st_size"] for s in elf.get_section_by_name(".symtab").iter_symbols() if tag in s.name]
    if not (size == 560):
        raise AssertionError()
    print("without force-import-all", size)
    for mode in ("first", "repeat"):
        diagnostics = (arc.OUT / mode / "diagnostics.log").read_text().splitlines()
        print(mode, "import diagnostics", len(diagnostics), "sample", sorted(set(diagnostics))[:2])
    pc, = [p for p, (s, n) in src.functions.items() if tag in s]
    seen = {VA: pc}
    a, rec = index.scan(src, target, VA, seen)
    if not (src.functions[pc] == repeat.functions[pc] and a == repeat.body(pc)):
        raise AssertionError()
    if not (index.metadata(src, pc) == index.metadata(repeat, pc)):
        raise AssertionError()
    if not (all(src.fields[pc+i] == repeat.fields[pc+i] for i in index.FIELDS[VA])):
        raise AssertionError()
    if not (len(set(seen.values())) == len(seen)):
        raise AssertionError()
    for name, dest, ref in (NOTIFY, POP, MSG, CHANNEL, COUNT, ABORT, LOCK, GUARD, arc.PANIC):
        q = src.slots[seen[dest]] if ref else seen[dest]
        print("helper", name, hex(ref or dest), "source/target", len(src.body(q)), len(target.body(ref or dest)))
    binary, ev = HERE / "body.bin", HERE / "windows.json"
    result = dict(target_sha256=arc.SHA, windows=[rec])
    files = {ev: (json.dumps(result, indent=2)+"\n").encode(), binary: a}
    row = dict(id="node115-foundation-out-receiver-5a572a0",
               label="out_recver counted UnboundedReceiver teardown, layout witness",
               component="foundation", dependency="rust-core", target="node115",
               start=VA, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
               source=dict(path=str(binary), encoding="binary", offset=0, body_sha256=arc.digest(a)),
               source_kind="rustc 1.95.0 ThinLTO drop glue with Tokio 1.53.1 and batch-17 message model",
               boundary_basis="Complete .text FDE with two incoming calls and matching CFI and LSDA",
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
    print("one rust-core FDE", len(a), "raw", rec["raw_equal_bytes"], "outside", rec["unmasked_equal_bytes"])


if __name__ == "__main__":
    main()
