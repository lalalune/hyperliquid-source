"""RE-008 #3926. Rebuild the HotStuff round advance and compare the whole #115 FDE."""
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "publisher", HERE.parent / "RE-008-node115-c3926-execution-publisher/verify.py")
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)  # also selects its build: 16 codegen units
admission, base = publisher.admission, publisher.base
from verify import Target, SHA, ROOT, check, sha

PC32, call, imported, CLOCK = base.PC32, publisher.call, publisher.imported, publisher.CLOCK
START, SIZE = 0x2e19920, 2040
SITE = 0x649dd10
PROPOSER, EVENT, COUNT, SECONDS, ADD_TIME, ADD_DAYS, RESET, NONE, LOCK, UNLOCK, FREE = (
    0x64e86f0, 0x64e7508, 0x64e5b78, 0x64e0f70, 0x64e0f78, 0x64e0aa0, 0x64e0840, 0x64df830, 0x64e01f8, 0x64e0f38,
    0x64df4a0)
base.LOCATIONS = {SITE: ("node/src/consensus/timer.rs", 23, 90)}
base.SLOTS = {0x64df4c0: 0x1680cab, PROPOSER: 0x595cb30, EVENT: 0x4eca000, COUNT: 0x57e7100, SECONDS: 0x15ed960,
              ADD_TIME: 0x162a9a0, ADD_DAYS: 0x16290d0, RESET: 0x5cf1fc0, NONE: 0x1680c10, LOCK: 0x5bb59d0,
              UNLOCK: 0x5bb5650, FREE: 0x635de30}
# Address and size: 0.05 seconds, and the last chrono date and time.
DELAY, LATEST = 0x459038, 0x4679d0
CONSTANTS = {DELAY: 8, LATEST: 12}

# chrono comes from its own vendored tree; tokio and parking_lot as in the other packets.
CHRONO = "src/node115-base/vendor/chrono-0.4.38"
base.VENDORS = [*base.VENDORS, CHRONO]
TREES = base.VENDORS[:-1]
base.MANIFEST = base.MANIFEST.replace(
    "[dependencies]\n",
    '[dependencies]\nchrono = { version = "=0.4.38", default-features = false, features = ["std"] }\n')
base.BUILDS = {"out": [step+["-Lcrate=DEPS", "--extern=chrono"] for step in base.BUILDS["out"]]}

DROP_TC = call("drop_in_place$LT$server..Tc$GT$", 0x2df8f70)
PROPOSE, SLEEP = imported("Selector8proposer", PROPOSER), imported("5Sleep5reset", RESET)
SLOW_LOCK, SLOW_UNLOCK = imported("RawMutex9lock_slow", LOCK), imported("RawMutex11unlock_slow", UNLOCK)
DEALLOC = imported("_rjem_sdallocx", FREE)
ADVANCE = ("out", "advance the round", r"server5State7advance17h", START, SIZE, [
    DROP_TC, PROPOSE, PROPOSE, imported("3Log7advance", EVENT), imported("6Counts3add", COUNT),
    (".LCPI", PC32, DELAY), imported("4time7seconds", SECONDS), imported("NaiveTime22overflowing_add_signed", ADD_TIME),
    imported("NaiveDate8add_days", ADD_DAYS), base.data(LATEST),
    call("drop_in_place$LT$server..Timeouts$GT$", 0x2dfbd90), base.COPY, CLOCK, SLEEP, PROPOSE, CLOCK, SLEEP,
    DEALLOC, DEALLOC, SLOW_LOCK, SLOW_UNLOCK, SLOW_LOCK, SLOW_UNLOCK, base.data(SITE),
    imported("option13unwrap_failed", NONE), call("drop_in_place$LT$server..error..Error$GT$", 0x2dfa490), base.COPY,
    base.RESUME, SLOW_UNLOCK, DROP_TC, base.RESUME, base.CLEANUP])
base.FUNCTIONS = [ADVANCE]
# Source edits that must break the match.
CONTROLS = {
    "delay computed before the clock is read": (
        "self.earliest = self.clock.checked_add_signed(delta(if self.paced { 0.05 } else { 0.0 }))",
        "let by = delta(if self.paced { 0.05 } else { 0.0 });\n            self.earliest = self.clock.checked_add_signed(by)"),
    "empty ring without a capacity": ("VecDeque::with_capacity(0)", "VecDeque::new()"),
    "error left in the result": ("Err(_error) => ()", "Err(_) => ()"),
    "mark kept when equal": ("if seen > round", "if seen >= round"),
    "checked next round": ("let next_round = round.saturating_add(1)", "let next_round = round + 1"),
}
publisher.HERE = admission.HERE = base.HERE = HERE
publisher.START, publisher.SIZE, publisher.PUBLISH = START, SIZE, ADVANCE
publisher.CONTROLS, publisher.FIXES = CONTROLS, {}


def dependencies(tmp):
    """The shared dependency build, with the chrono tree added."""
    shutil.copytree(ROOT / CHRONO, tmp / "vendor" / Path(CHRONO).name)
    trees, base.VENDORS = base.VENDORS, TREES
    try:
        admission.dependencies(tmp)
    finally:
        base.VENDORS = trees


def pointed(target, blobs):
    """The two constants behind the data relocations, read from both sides."""
    obj, index = publisher.model(blobs)
    elf = ELFFile(io.BytesIO(bytes(obj.data)))
    symbols = elf.get_section_by_name(".symtab")
    table, = [s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == index]
    rows, constants = {r["r_offset"]: r for r in table.iter_relocations()}, {}
    for (name, _, dest), (off, *_) in zip(ADVANCE[5], obj.relocs(index), strict=True):
        if dest in CONSTANTS:
            size, symbol = CONSTANTS[dest], symbols.get_symbol(rows[off]["r_info_sym"])
            start = symbol["st_value"]+rows[off]["r_addend"]+4
            found = elf.get_section(symbol["st_shndx"]).data()[start:start+size]
            check(len(found) == size and found == target.read(".rodata", dest, size), (name, hex(dest)))
            constants[hex(dest)] = found.hex()
    check(len(constants) == len(CONSTANTS), "every constant")
    return dict(constants=constants)


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = base.facts(target)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as one, tempfile.TemporaryDirectory(dir=ROOT / "work") as two, \
            ThreadPoolExecutor(3) as workers:
        one, two = Path(one), Path(two)
        for tmp in (one, two):
            dependencies(tmp)
        first, second = workers.map(admission.compile_model, (one, two))
        edited = list(workers.map(publisher.compile_edit, [one]*len(CONTROLS), CONTROLS))
    base.build = lambda: {"out": first}
    records, code = base.rebuild(target)
    base.build = lambda: {"out": second}
    check((records, code) == base.rebuild(target), "two fresh builds")
    record, = records
    publisher.distinct(first)
    known |= pointed(target, first)
    controls = {name: publisher.control(target, blobs, CONTROLS[name])
                for name, blobs in zip(CONTROLS, edited, strict=True)}
    result = dict(target_sha256=SHA, vendors=base.VENDORS, manifest=base.MANIFEST, builds=base.BUILDS,
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  **known, controls=controls, records=records)
    for name, text in (("records.json", json.dumps(result, indent=1)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n", encoding="utf-8")
        check((HERE / name).read_text(encoding="utf-8") == text+"\n", name)
    c = record["comparison"]
    print(hex(START), record["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
          len(record["relocations"]), "edges")
    for name, found in controls.items():
        print("control:", name, found["size"])
    print(f"PASS #115 round advance, 1 FDE, {SIZE} bytes, {SIZE} corruption controls, two builds, "
          f"{len(CONSTANTS)} constants, {len(CONTROLS)} source controls")


if __name__ == "__main__":
    main()
