"""RE-008 #3926. Rebuild the consensus connection task poll and compare the whole #115 FDE."""
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import io
import json
from pathlib import Path
import struct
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

PC32, PLT32, GOTPCREL, RESUME, CLEANUP = base.PC32, base.PLT32, base.GOTPCREL, base.RESUME, base.CLEANUP
data, drops, slow = base.data, admission.drops, admission.slow
FREE, WAIT, WAKE, COUNTS, PEER = (
    admission.FREE, admission.WAIT, admission.WAKE, admission.COUNTS, admission.PEER)
# This model sends `Vec<u8>`, as the task does; the admission packet had `String`, which drops the same way.
TEXTS = drops("Counted$LT$alloc..vec..Vec$LT$u8", admission.TEXTS[2])
ADMITTED = [(*f[:-1], [TEXTS if edge == admission.TEXTS else edge for edge in f[-1]]) for f in base.FUNCTIONS]
admission.HERE = base.HERE = HERE
# The two crates of the model use edition 2024 and the default number of codegen units.
base.BUILDS = {"out": [[a.replace("--edition=2021", "--edition=2024").replace("-Ccodegen-units=4", "-Ccodegen-units=16")
                        for a in step] for step in base.BUILDS["out"]]}
START, SIZE, STATES = 0x2af9c10, 1327, 0x604374
RESUMED, SENT, TEXT = 0x6448238, 0x6448250, 0x43e0ca
LABEL = b"\x1bconsensus connection bytes \xc0\x01:\xc0\x00"
base.LOCATIONS |= {RESUMED: ("node/src/consensus/server.rs", 605, 18), SENT: ("node/src/consensus/server.rs", 613, 50)}
base.SLOTS |= {0x64e1368: 0x1681e60, 0x64e1360: 0x1681e80, 0x64e0990: 0x1629690, 0x64e1f78: 0x1687690,
               0x64e1370: 0x16882a0, 0x64df6e8: 0x141e3a0}


def got(name, slot):
    return name, GOTPCREL, slot


READER = drops("Reader$LT$server..Conn", 0x2ac3470)
CONN, HANDLES = drops("Conn$GT$", 0x2ab9750), drops("Handles$GT$", 0x2ac1fb0)
FRAMES = drops("Counted$LT$alloc..vec..Vec$LT$u8", 0x2ac03f0)
POLL = ("out", "poll the task of an external transaction connection", r"5admit28_.*closure", START, SIZE, [
    (".rodata.", PC32, STATES), data(RESUMED), got("panic_const_async_fn_resumed", 0x64e1368),
    data(RESUMED), got("panic_const_async_fn_resumed_panic", 0x64e1360), READER,
    ("server9poll_read", PLT32, 0x2b788e0), ("server4stop", PLT32, 0x2aaa0e0), FREE,
    got("server5clock3now", 0x64e0990), ("server7limited", PLT32, 0x595ec00), FREE,
    data(SENT), ("Counted$LT$T$GT$4send", PLT32, 0x2cede00),
    got("IpAddr", 0x64e1f78), got("Display3fmt", 0x64e1370), data(TEXT), got("format12format_inner", 0x64df6e8),
    ("server4stop", PLT32, 0x2aa8ca0), FREE, ("11search_tree", PLT32, 0x1d662d0),
    ("VecDeque$LT$T$C$A$GT$16binary_search_by", PLT32, 0x24c9eb0), CONN, HANDLES, FRAMES, slow(PEER), slow(COUNTS),
    WAIT, WAKE, RESUME, WAKE, HANDLES, FRAMES, slow(PEER), slow(COUNTS), FREE, FREE,
    CONN, HANDLES, FRAMES, slow(PEER), slow(COUNTS), RESUME, CLEANUP])
base.FUNCTIONS = [POLL]
# Source edits that must break the match.
CONTROLS = {
    "guard as a temporary": ("            let mut counts = counts.lock();\n            if let Some(count) = counts.get_mut(",
                             "            if let Some(count) = counts.lock().get_mut("),
    "frame limit": ("0xa7_d8c0", "0xa7_d8c1"),
    "rate cap": ("bytes.len(), 10_000, &now", "bytes.len(), 10_001, &now"),
    "count not saturating": ("count.saturating_sub(1)", "count.wrapping_sub(1)"),
    "send without the option": (
        "if let Some(message) = ctx.take(bytes) { let _ = sender.send(message); }",
        "{ let message = ctx.take(bytes); if message.is_some() { let _ = sender.send(message.unwrap()); } }"),
}


def pointed(target, blobs):
    """What the data relocations point at: the state table, by body offset, and the text of the label."""
    states = [STATES+x-START for x in struct.unpack("<4i", target.read(".rodata", STATES, 16))]
    check(target.read(".rodata", TEXT, len(LABEL)) == LABEL, "label in #115")
    check(sum(LABEL in blob for blob in blobs) >= 1, "label in the model")
    found = []
    for obj in map(Object, blobs):
        for name, kind, index, value, size in obj.syms:
            if kind == 2 and index and value == 0 and size == SIZE and base.re.search(POLL[2], name):
                found.append(model_states(obj, index))
    check(found == [states], ("state table", found, states))
    return dict(states=states, label=LABEL.hex())


def model_states(obj, index):
    """Body offsets in the jump table of the function in section `index`."""
    elf = ELFFile(io.BytesIO(bytes(obj.data)))
    symbols = elf.get_section_by_name(".symtab")
    rows = next(s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == index)
    first = min(rows.iter_relocations(), key=lambda r: (r["r_offset"], r["r_info_sym"], r["r_addend"], r["r_info_type"]))
    symbol = symbols.get_symbol(first["r_info_sym"])
    table, start = symbol["st_shndx"], symbol["st_value"]+first["r_addend"]+4
    rows = next(s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == table)
    out = {}
    for r in rows.iter_relocations():
        to = symbols.get_symbol(r["r_info_sym"])
        if start <= r["r_offset"] < start+16:
            check(to["st_shndx"] == index, "table entry leaves the function")
            out[r["r_offset"]] = to["st_value"]+r["r_addend"]-(r["r_offset"]-start)
    return [out[k] for k in sorted(out)]


def control(target, blobs, edit):
    """No rebuilt task poll may equal the target function after a source edit."""
    actual, sizes = target.body(START), []
    for obj in map(Object, blobs):
        for name, kind, index, value, _ in obj.syms:
            if kind == 2 and index and value == 0 and base.re.search(POLL[2], name) and "drop_in_place" not in name:
                body = obj.body(index)
                masked = {i for off, *_ in obj.relocs(index) for i in range(off, off+4)}
                check(len(body) != SIZE or any(a != b for i, (a, b) in enumerate(zip(actual, body)) if i not in masked),
                      "control still matches")
                sizes.append(len(body))
    check(len(sizes) == 2, "both task polls")
    return dict(edit=list(edit), sizes=sorted(sizes))


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = base.facts(target)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as one, tempfile.TemporaryDirectory(dir=ROOT / "work") as two, \
            ThreadPoolExecutor(3) as pool:
        one, two = Path(one), Path(two)
        list(pool.map(admission.dependencies, (one, two)))
        first, second, *edited = pool.map(
            admission.compile_model, (one, two, *[one]*len(CONTROLS)), (None, None, *CONTROLS.values()))
    base.build = lambda: {"out": first}
    records, code = base.rebuild(target)
    base.build = lambda: {"out": second}
    check((records, code) == base.rebuild(target), "two fresh builds")
    admission.distinct_slots(target, first)
    known |= pointed(target, first)
    # The same build still gives both admission functions, which are registered from their own packet.
    objects = [Object(blob) for blob in first]
    for _, *unit in ADMITTED:
        base.analyze(target, objects, *unit)
    controls = {name: control(target, blobs, edit) for (name, edit), blobs in zip(CONTROLS.items(), edited)}
    result = dict(target_sha256=SHA, vendors=base.VENDORS, manifest=base.MANIFEST, builds=base.BUILDS,
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  **known, controls=controls, records=records)
    for name, text in (("records.json", json.dumps(result, indent=1)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check((HERE / name).read_text() == text+"\n", name)
    row, = records
    c = row["comparison"]
    print(hex(row["start"]), row["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
          len(row["relocations"]), "edges")
    for name, found in controls.items():
        print("control:", name, found["sizes"])
    print(f"PASS #115 connection task, 1 FDE, {SIZE} bytes, {SIZE} corruption controls, two builds, "
          f"both admission functions from the same build, {len(CONTROLS)} source controls")


if __name__ == "__main__":
    main()
