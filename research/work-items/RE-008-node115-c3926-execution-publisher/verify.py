"""RE-008 #3926. Rebuild the execution state publisher and compare the whole #115 FDE."""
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
    "admission", HERE.parent / "RE-008-node115-c3926-connection-admission/verify.py")
admission = importlib.util.module_from_spec(spec)
spec.loader.exec_module(admission)
base = admission.base
from verify import Object, Target, SHA, ROOT, check, sha

PC32, PLT32, GOTPCREL, data = base.PC32, base.PLT32, base.GOTPCREL, base.data
admission.HERE = base.HERE = HERE
base.BUILDS = {"out": [["-Ccodegen-units=16" if a == "-Ccodegen-units=4" else a for a in step]
                       for step in base.BUILDS["out"]]}
check(any("-Ccodegen-units=16" in step for step in base.BUILDS["out"]), "sixteen codegen units")

START, SIZE = 0x2af7150, 1694
FILE = "node/src/consensus/execution_state.rs"
base.LOCATIONS = {at: (FILE, line, column) for at, line, column in (
    (0x6448148, 128, 34), (0x6448160, 138, 29), (0x6448178, 139, 30),
    (0x6448190, 153, 30), (0x64481a8, 154, 21), (0x64481c0, 155, 30))}
MAYBE, CHECK_IPS, UPDATE_IPS, WATCH, SEND, OBSERVE = base.LOCATIONS
TEXTS = {0x6060ba: b"firewall_ips_maybe_update", 0x6060d3: b"check_computed_ips", 0x6060e5: b"update_computed_ips"}
MALLOC, ALLOC_ERROR, NOW, DUE, PEERS, COMPUTE, METRIC = (
    0x64df480, 0x64df498, 0x64e0990, 0x64e0008, 0x64e5bf0, 0x64e7408, 0x64e1010)
base.SLOTS = {MALLOC: 0x6355830, ALLOC_ERROR: 0x141e264, 0x64df4c0: 0x1680cab, NOW: 0x1629690, DUE: 0x154ce40,
              PEERS: 0x5b2aa70, COMPUTE: 0x5b2b150, METRIC: 0x1547530}
# Floating-point constants by relocation offset: address and size.
CONSTANTS = {1537: (0x451210, 16), 1545: (0x450170, 16), 1565: (0x458d50, 8), 1577: (0x459010, 8)}


def call(symbol, dest):
    return symbol, PLT32, dest


def imported(symbol, slot):
    return symbol, GOTPCREL, slot


CLOCK = call("Timespec3now", 0x5c842e0)
DROP_IPS = call("drop_in_place$LT$server..ips..Computed", 0x2ab8410)
PUBLISH = ("out", "publish the execution state", r"Publisher7publish17h", START, SIZE, [
    CLOCK, imported("server5clock3now", NOW), imported("clock6Ticker3due", DUE),
    data(0x6060ba), data(MAYBE), call("server5scope", 0x29b9a90),
    imported("server3ips5peers", PEERS), imported("server3ips7compute", COMPUTE),
    data(0x6060d3), data(CHECK_IPS), call("server5scope", 0x29be600),
    data(0x6060e5), data(UPDATE_IPS), call("server5scope", 0x29c5860), DROP_IPS,
    call("server7updates", 0x2af6580), call("FnOnce$LT$A$GT$$u20$for$u20$$RF$mut", 0x26a7880),
    imported("_rjem_malloc", MALLOC), call("BTreeSet$LT$T$C$A$GT$$u20$as$u20$core..cmp..Ord$GT$3cmp", 0x23316c0),
    data(WATCH), call("Watch$LT$T$GT$4send", 0x2502370), base.COPY, data(SEND),
    call("Sender$LT$T$GT$4send", 0x2cedc50), CLOCK, call("Timespec12sub_timespec", 0x5c84210),
    *[(".LCPI", PC32, at) for at, _ in CONSTANTS.values()],
    data(OBSERVE), imported("metric9Histogram7observe", METRIC), imported("raw_vec12handle_error", ALLOC_ERROR),
    DROP_IPS, call("drop_in_place$LT$server..Update", 0x2abc3f0), base.RESUME, base.CLEANUP])
base.FUNCTIONS = [PUBLISH]
# Source edits that must break the match.
CONTROLS = {
    "address borrowed in place": ("since(state, (self.first, self.second), me)",
                                  "updates(state, Some((self.first, self.second)), &me)"),
    "infinity test only": ("elapsed.is_finite()", "elapsed != f64::INFINITY"),
    "four-byte metric count": ("count: usize", "count: u32"),
    "row address one byte earlier": ("pad: [u8; 5], place: (Ipv4Addr, u8), tail: [u8; 6]",
                                     "pad: [u8; 4], place: (Ipv4Addr, u8), tail: [u8; 7]"),
    "state without interior mutability": ("reads: std::cell::Cell<u64>", "reads: u64"),
}
FIXES = {"state without interior mutability": ("reads: std::cell::Cell::new(0)", "reads: 0")}


def model(blobs):
    """The object and section that hold the rebuilt function."""
    (found,) = [(obj, index) for obj in map(Object, blobs) for name, kind, index, value, size in obj.syms
                if kind == 2 and index and value == 0 and size == SIZE and base.re.search(PUBLISH[2], name)]
    return found


def pointed(target, blobs):
    """The constants, label texts and panic locations behind the data relocations, read from both sides."""
    obj, index = model(blobs)
    elf = ELFFile(io.BytesIO(bytes(obj.data)))
    symbols = elf.get_section_by_name(".symtab")
    tables = {s["sh_info"]: s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"}

    def place(section, offset):
        """Section and offset that the relocation at `offset` points to."""
        row, = [r for r in tables[section].iter_relocations() if r["r_offset"] == offset]
        symbol = symbols.get_symbol(row["r_info_sym"])
        return symbol["st_shndx"], symbol["st_value"]+row["r_addend"]

    def read(section, start, size):
        return elf.get_section(section).data()[start:start+size]

    constants, texts = {}, {}
    for (_, kind, dest), (off, *_) in zip(PUBLISH[5], obj.relocs(index), strict=True):
        if kind != PC32:
            continue
        section, start = place(index, off)
        start += 4
        if off in CONSTANTS:
            at, size = CONSTANTS[off]
            found, wanted = read(section, start, size), target.read(".rodata", at, size)
            check(at == dest and len(found) == size and found == wanted, ("constant", hex(at)))
            constants[hex(at)] = found.hex()
        elif dest in TEXTS:
            text = TEXTS[dest]
            check(read(section, start, len(text)) == target.read(".rodata", dest, len(text)) == text, ("text", text))
            texts[hex(dest)] = text.decode()
        else:
            check(dest in base.LOCATIONS and len(read(section, start, 24)) == 24, ("location", hex(dest)))
    check(len(constants) == len(CONSTANTS) and len(texts) == len(TEXTS), "every constant and text")
    return dict(constants=constants, texts=texts)


def distinct(blobs):
    """Different code destinations have different model symbols, and equal ones the same."""
    obj, index = model(blobs)
    seen = {}
    for (_, kind, dest), (_, _, _, symbol, *_) in zip(PUBLISH[5], obj.relocs(index), strict=True):
        if kind != PC32:
            check(seen.setdefault(dest, symbol) == symbol, (hex(dest), symbol))
    check(len(set(seen.values())) == len(seen), "one symbol per destination")


def control(target, blobs, edit):
    """The rebuilt function may not equal the target after a source edit."""
    actual, sizes = target.body(START), []
    for obj in map(Object, blobs):
        for name, kind, index, value, _ in obj.syms:
            if kind == 2 and index and value == 0 and base.re.search(PUBLISH[2], name):
                body = obj.body(index)
                masked = {i for off, *_ in obj.relocs(index) for i in range(off, off+4)}
                check(len(body) != SIZE or any(a != b for i, (a, b) in enumerate(zip(actual, body)) if i not in masked),
                      ("control still matches", edit))
                sizes.append(len(body))
    check(len(sizes) == 1, ("one function", edit))
    return dict(edit=list(edit), size=sizes[0])


def compile_edit(tmp, name):
    """Compile one control; an edit that needs a second one to compile has it in `FIXES`."""
    source = (HERE / "source/server.rs").read_text()
    whole = source
    for edit in filter(None, (CONTROLS[name], FIXES.get(name))):
        check(whole.count(edit[0]) == 1, edit[0])
        whole = whole.replace(*edit)
    return admission.compile_model(tmp, (source, whole))


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = base.facts(target)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as one, tempfile.TemporaryDirectory(dir=ROOT / "work") as two, \
            ThreadPoolExecutor(3) as pool:
        one, two = Path(one), Path(two)
        list(pool.map(admission.dependencies, (one, two)))
        first, second = pool.map(admission.compile_model, (one, two))
        edited = list(pool.map(compile_edit, [one]*len(CONTROLS), CONTROLS))
    base.build = lambda: {"out": first}
    records, code = base.rebuild(target)
    base.build = lambda: {"out": second}
    check((records, code) == base.rebuild(target), "two fresh builds")
    record, = records
    distinct(first)
    known |= pointed(target, first)
    controls = {name: control(target, blobs, CONTROLS[name]) for name, blobs in zip(CONTROLS, edited, strict=True)}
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
    print(f"PASS #115 execution state publisher, 1 FDE, {SIZE} bytes, {SIZE} corruption controls, two builds, "
          f"{len(CONSTANTS)} constants, {len(TEXTS)} texts, {len(CONTROLS)} source controls")


if __name__ == "__main__":
    main()
