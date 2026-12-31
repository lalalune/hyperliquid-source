"""RE-008 #3926. Rebuild the RPC store update task and compare the whole #115 FDE."""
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
WAIT, WAKE, data, slow = admission.WAIT, admission.WAKE, base.data, admission.slow
admission.HERE = base.HERE = HERE
base.BUILDS = {"out": [[a.replace("--edition=2021", "--edition=2024") for a in step] for step in base.BUILDS["out"]]}
check(any("-Ccodegen-units=4" in step for step in base.BUILDS["out"]), "four codegen units")

START, SIZE = 0x4faf9c0, 1537
TABLES = [0x91929c, 0x9192ac, 0x9192bc]  # state tables of the task, the metered receive, tokio's receive
RPC, METER, QUEUE = "node/src/consensus/rpc.rs", 0x649ff28, 0x649fc60
TASK, TXS_LEN, BLOCKS_LEN, TX, BLOCK = 0x649fa88, 0x649faa0, 0x649fab8, 0x649f9f0, 0x649f9d8
base.LOCATIONS = {
    TASK: (RPC, 108, 60), TXS_LEN: (RPC, 112, 71), BLOCKS_LEN: (RPC, 113, 97), BLOCK: (RPC, 172, 22),
    TX: (RPC, 175, 36), METER: ("net_utils/src/channel.rs", 97, 47), QUEUE: (base.TOKIO+"sync/mpsc/unbounded.rs", 167, 47)}
TEXTS = {0x9199ce: b"Rpc store size stats", 0x9199a7: b"tx_hash_to_tx", 0x9199b4: b"block_hash_to_signed_block",
         0x432e8e: RPC.encode()}
FLAG = 0x64f01c0
RESUMED, POISONED, NOW, DUE, ONCE = 0x64e1368, 0x64e1360, 0x64e0990, 0x64e0008, 0x64df9f0
TXS, BLOCKS, LOG = 0x64e7258, 0x64e7260, 0x64e7208
base.SLOTS = {0x64df4c0: 0x1680cab, admission.LOCK: 0x5bb59d0, admission.UNLOCK: 0x5bb5650, RESUMED: 0x1681e60,
              POISONED: 0x1681e80, NOW: 0x1629690, DUE: 0x154ce40, ONCE: 0x5c87d50,
              TXS: 0x5a8e800, BLOCKS: 0x5a8e320, LOG: 0x5a8c110}


def scope(dest):
    return "server3rpc5scope", PLT32, dest


def states(dest):
    return ".rodata.", PC32, dest


def resumed(place):
    return [data(place), ("panic_const_async_fn_resumed_panic", GOTPCREL, POISONED),
            data(place), ("panic_const_async_fn_resumed", GOTPCREL, RESUMED)]


def flag(offset):
    return "server3rpc7ENABLED", PC32, FLAG+offset


RECEIVER = ("drop_in_place$LT$server..channel..Receiver", PLT32, 0x4f354e0)
STORE = ("drop_in_place$LT$server..rpc..Store", PLT32, 0x4f33710)
MESSAGE = ("drop_in_place$LT$server..Message", PLT32, 0x4f33da0)
POLL = ("out", "poll the RPC store update task", r"3rpc5start28_.*closure", START, SIZE, [
    *map(states, TABLES), *resumed(TASK), *resumed(METER), *resumed(QUEUE),
    ("poll_fn..PollFn", PLT32, 0x5aabb20), ("server5clock3now", GOTPCREL, NOW), ("clock6Ticker3due", GOTPCREL, DUE),
    data(TXS_LEN), scope(0x4f295c0), data(BLOCKS_LEN), scope(0x4f29f00), flag(24),
    data(0x9199ce), data(0x9199a7), data(0x9199b4), ("server3rpc12Log", PLT32, 0x4e3f320),
    data(0x432e8e), data(TX), scope(0x4f25d60), data(0x432e8e), data(BLOCK), scope(0x4f0f310),
    RECEIVER, slow(TXS), slow(BLOCKS), slow(LOG), flag(0), flag(24), data(0x63fe250), data(0x63fe278),
    ("Once4call", GOTPCREL, ONCE), WAIT, WAKE, RESUME, slow(BLOCKS), CLEANUP, STORE, slow(LOG), WAKE, MESSAGE,
    RECEIVER, STORE, slow(LOG), RESUME, CLEANUP])
# Offsets into the symbol or section, where not zero, by relocation offset.
INTO = {57: 16, 90: 32, 574: 24, 1232: 24}
base.FUNCTIONS = [POLL]
# Source edits that must break the match.
CONTROLS = {
    "count every receive": ("if item.is_some() { self.len", "{ self.len"),
    "match in the task body": (
        "store.apply(message);",
        "{ let Store { txs, blocks } = &store; match message { "
        "Message::Tx { hash, block } => txs.insert(hash, block, (FILE, 175), None), "
        "Message::Block { hash, block } => blocks.insert(hash, block, (FILE, 172), None) } }"),
    "no lazy static": ("let _ = &*ENABLED;", ""),
    "insert line": ("(FILE, 175), None", "(FILE, 176), None"),
    "receiver two words shorter": (", pub name: &'static str }", " }"),
}
FIXES = {"receiver two words shorter": (', name: black_box("rpc") }', " }")}


class Whole(Object):
    """Object whose nonzero symbol offsets are checked against `INTO` and then taken out of the addend."""
    def relocs(self, index):
        poll = any(kind == 2 and i == index and size == SIZE and base.re.search(POLL[2], name)
                   for name, kind, i, _, size in self.syms)
        for off, typ, add, *rest in super().relocs(index):
            if poll and off in INTO:
                check(add == INTO[off]-4, ("symbol offset", off, add))
                add = -4
            yield off, typ, add, *rest


base.Object = Whole


def model(blobs):
    """The object and section that hold the rebuilt poll."""
    (found,) = [(obj, index) for obj in map(Object, blobs) for name, kind, index, value, size in obj.syms
                if kind == 2 and index and value == 0 and size == SIZE and base.re.search(POLL[2], name)]
    return found


def pointed(target, blobs):
    """The three state tables by body offset, and the texts and helper identities behind the relocations."""
    obj, index = model(blobs)
    elf = ELFFile(io.BytesIO(bytes(obj.data)))
    symbols, tables = elf.get_section_by_name(".symtab"), []
    rows = {s["sh_info"]: s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA"}
    first = sorted(rows[index].iter_relocations(), key=lambda r: r["r_offset"])[:3]
    for at, row in zip(TABLES, first, strict=True):
        symbol = symbols.get_symbol(row["r_info_sym"])
        start, found = symbol["st_value"]+row["r_addend"]+4, {}
        for r in rows[symbol["st_shndx"]].iter_relocations():
            to = symbols.get_symbol(r["r_info_sym"])
            if start <= r["r_offset"] < start+16:
                check(to["st_shndx"] == index, "table entry leaves the function")
                found[r["r_offset"]] = to["st_value"]+r["r_addend"]-(r["r_offset"]-start)
        want = [at+x-START for x in struct.unpack("<4i", target.read(".rodata", at, 16))]
        check([found[k] for k in sorted(found)] == want, ("state table", hex(at), found, want))
        tables.append(want)
    for at, text in TEXTS.items():
        check(target.read(".rodata", at, len(text)) == text, ("text in #115", text))
        check(any(text in blob for blob in blobs), ("text in the model", text))
    return dict(states=tables, texts={hex(k): v.decode() for k, v in TEXTS.items()})


def distinct(blobs):
    """Different code destinations have different model symbols, and equal ones the same."""
    obj, index = model(blobs)
    seen = {}
    for (_, kind, dest), (_, _, _, symbol, *_) in zip(POLL[5], obj.relocs(index), strict=True):
        if kind != PC32:
            check(seen.setdefault(dest, symbol) == symbol, (hex(dest), symbol))
    check(len(set(seen.values())) == len(seen), "one symbol per destination")


def control(target, blobs, edit):
    """No rebuilt poll may equal the target after a source edit."""
    actual, sizes = target.body(START), []
    for obj in map(Object, blobs):
        for name, kind, index, value, _ in obj.syms:
            if kind == 2 and index and value == 0 and base.re.search(POLL[2], name) and "drop_in_place" not in name:
                body = obj.body(index)
                masked = {i for off, *_ in obj.relocs(index) for i in range(off, off+4)}
                check(len(body) != SIZE or any(a != b for i, (a, b) in enumerate(zip(actual, body)) if i not in masked),
                      "control still matches")
                sizes.append(len(body))
    check(len(sizes) == 1, ("one poll", edit))
    return dict(edit=list(edit), size=sizes[0])


def compile_edit(tmp, name):
    """Compile one control; an edit that needs a second one to compile has it in `FIXES`."""
    if name not in FIXES:
        return admission.compile_model(tmp, CONTROLS[name])
    source = (HERE / "source/server.rs").read_text()
    whole = source
    for edit in (CONTROLS[name], FIXES[name]):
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
    for field in record["relocations"]:
        field["addend"] += INTO.get(field["offset"], 0)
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
    print(f"PASS #115 RPC store update task, 1 FDE, {SIZE} bytes, {SIZE} corruption controls, two builds, "
          f"three state tables, {len(CONTROLS)} source controls")


if __name__ == "__main__":
    main()
