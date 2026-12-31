"""RE-008 #3926. Rebuild the measured home validator lookup and compare the whole #115 FDE."""
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "publisher", HERE.parent / "RE-008-node115-c3926-execution-publisher/verify.py")
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)  # also selects its build: 16 codegen units
admission, base = publisher.admission, publisher.base
from verify import Object, Target, SHA, ROOT, check, sha

PC32, data, call, imported, CLOCK = base.PC32, base.data, publisher.call, publisher.imported, publisher.CLOCK
START, SIZE = 0x2a4fc50, 1743
EXPECT, SITE = 0x602106, 0x6444008
MESSAGE = b"Home validator is inactive. May not have enough stake to be in active set."
LOCK, UNLOCK, SAMPLE, RECORD, MODE, ONCE, FAILED = (
    0x64e0fd8, 0x64e0fe8, 0x64e1028, 0x64e7058, 0x64e0918, 0x64df9f0, 0x64df770)
base.LOCATIONS = {SITE: ("node/src/consensus/server.rs", 221, 30)}
base.SLOTS = {0x64df4c0: 0x1680cab, LOCK: 0x5bb1a60, UNLOCK: 0x5bb2110, SAMPLE: 0x1562120, RECORD: 0x4771f70,
              MODE: 0x64f06c0, ONCE: 0x5c87d50, FAILED: 0x1680bd0}
# Floating-point constants: address and size. The last one is the reporting threshold in seconds.
CONSTANTS = {0x451210: 16, 0x450170: 16, 0x458d50: 8, 0x459010: 8, 0x459608: 8}
REPORT = 0x64f01c0

SINCE = call("Timespec12sub_timespec", 0x5c84210)
SEARCH = call("11search_tree", 0x4d38140)
RING = call("VecDeque$LT$T$C$A$GT$16binary_search_by", 0x57f8e00)
RELEASE, FORCE = imported("18unlock_shared_slow", UNLOCK), imported("Once4call", ONCE)


def pool(*dests):
    return [(".LCPI", PC32, dest) for dest in dests]


def report(offset):
    return "server6REPORT", PC32, REPORT+offset


SECONDS = pool(0x451210, 0x450170, 0x458d50)
READ = ("out", "read the index of the home validator", r"server10home_index17h", START, SIZE, [
    CLOCK, imported("16lock_shared_slow", LOCK), CLOCK, SINCE, *pool(0x459010), SEARCH, *SECONDS, *pool(0x459010),
    CLOCK, SINCE, SEARCH, RING, CLOCK, SINCE, *pool(0x459010), *SECONDS, *pool(0x459010),
    imported("sampler13sample_one_in", SAMPLE), imported("sampler6record", RECORD), *pool(0x459608),
    imported("sampler4MODE", MODE), report(24), RING, CLOCK, SINCE, *SECONDS, RELEASE,
    data(0x6411220), data(0x6411248), FORCE, report(0), report(24), data(0x63fe250), data(0x63fe278), FORCE,
    data(EXPECT), data(SITE), imported("13expect_failed", FAILED), RELEASE, base.CLEANUP, base.RESUME, RELEASE,
    base.CLEANUP])
# Offsets into the symbol, where not zero, by relocation offset.
INTO = {1127: 24, 1569: 24}
base.FUNCTIONS = [READ]
# Source edits that must break the match.
CONTROLS = {
    "one call level fewer": ("lookup::index(&state.validators, home)", "state.validators.get(&home)"),
    "call site copied once": ("    let site = *site;\n    timed(lock, &site, read)", "    timed(lock, site, read)"),
    "earlier start of the overlap": ("enter.max(writer)", "enter.min(writer)"),
    "sample one in sixty": ("NonZeroUsize::new(50)", "NonZeroUsize::new(60)"),
    "another reporting mode": ("| 32)", "| 31)"),
}
publisher.HERE = admission.HERE = base.HERE = HERE
publisher.START, publisher.SIZE, publisher.PUBLISH = START, SIZE, READ
publisher.CONTROLS, publisher.FIXES = CONTROLS, {}


class Whole(Object):
    """Object whose nonzero symbol offsets are checked against `INTO` and then taken out of the addend."""
    def relocs(self, index):
        ours = any(kind == 2 and i == index and size == SIZE and base.re.search(READ[2], name)
                   for name, kind, i, _, size in self.syms)
        for off, typ, add, *rest in super().relocs(index):
            if ours and off in INTO:
                check(add == INTO[off]-4, ("symbol offset", off, add))
                add = -4
            yield off, typ, add, *rest


base.Object = publisher.Object = Whole


def pointed(target, blobs):
    """The constants and the message behind the data relocations, read from both sides."""
    obj, index = publisher.model(blobs)
    elf = ELFFile(io.BytesIO(bytes(obj.data)))
    symbols = elf.get_section_by_name(".symtab")
    table, = [s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == index]
    rows, constants, messages = {r["r_offset"]: r for r in table.iter_relocations()}, {}, 0
    for (name, _, dest), (off, *_) in zip(READ[5], obj.relocs(index), strict=True):
        if dest not in CONSTANTS and dest != EXPECT:
            continue
        size = CONSTANTS.get(dest, len(MESSAGE))
        symbol = symbols.get_symbol(rows[off]["r_info_sym"])
        start = symbol["st_value"]+rows[off]["r_addend"]+4
        found = elf.get_section(symbol["st_shndx"]).data()[start:start+size]
        check(len(found) == size and found == target.read(".rodata", dest, size), (name, hex(dest)))
        if dest == EXPECT:
            check(found == MESSAGE, "message")
            messages += 1
        else:
            constants[hex(dest)] = found.hex()
    check(len(constants) == len(CONSTANTS) and messages == 1, "every constant and the message")
    return dict(constants=constants, texts={hex(EXPECT): MESSAGE.decode()})


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = base.facts(target)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as one, tempfile.TemporaryDirectory(dir=ROOT / "work") as two, \
            ThreadPoolExecutor(3) as workers:
        one, two = Path(one), Path(two)
        list(workers.map(admission.dependencies, (one, two)))
        first, second = workers.map(admission.compile_model, (one, two))
        edited = list(workers.map(publisher.compile_edit, [one]*len(CONTROLS), CONTROLS))
    base.build = lambda: {"out": first}
    records, code = base.rebuild(target)
    base.build = lambda: {"out": second}
    check((records, code) == base.rebuild(target), "two fresh builds")
    record, = records
    for field in record["relocations"]:
        field["addend"] += INTO.get(field["offset"], 0)
    publisher.distinct(first)
    known |= pointed(target, first)
    controls = {name: publisher.control(target, blobs, CONTROLS[name])
                for name, blobs in zip(CONTROLS, edited, strict=True)}
    result = dict(target_sha256=SHA, vendors=base.VENDORS, manifest=base.MANIFEST, builds=base.BUILDS,
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  **known, controls=controls, records=records)
    for name, text in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check((HERE / name).read_text() == text+"\n", name)
    c = record["comparison"]
    print(hex(START), record["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
          len(record["relocations"]), "edges")
    for name, found in controls.items():
        print("control:", name, found["size"])
    print(f"PASS #115 home validator read, 1 FDE, {SIZE} bytes, {SIZE} corruption controls, two builds, "
          f"{len(CONSTANTS)} constants, one message, {len(CONTROLS)} source controls")


if __name__ == "__main__":
    main()
