"""Export and replay the Linux #115 peer tracker operation from rustc object files."""
import argparse
import importlib.util
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PREVIOUS = HERE.parent / "RE-001-foundation-tracker-bindings"
spec = importlib.util.spec_from_file_location("peer_tracker_capture", PREVIOUS / "capture.py")
compiler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(compiler)
from byte_progress import compare, compare_data, digest, loads_evidence, require
from unwind_compare_115 import Image, SHA256, load_target

START, END = 0x595EC00, 0x595F2D7
CIE, FDE, LSDA = 0x103D604, 0x1390E64, 0x3DAE48
CALLS = ((0x2AF8BE0, 0x2AF8F42), (0x2AF8BE0, 0x2AF8FDA), (0x2AF9C10, 0x2AF9D31))
GOT = {
    0x64E0B18: 0x150B310, 0x64DFFE8: 0x14C2C50, 0x64E01F8: 0x5BB59D0,
    0x64E0F38: 0x5BB5650, 0x64EBA00: 0x4EFBDC0, 0x64DF4C0: 0x1680CAB,
    0x64EFA28: 0x5CAD7B0,
}
# STT_FUNC field, relocation type, compiler symbol fragment, symbol/GOT/PLT VA.
PLAN = (
    (62, 9, "memcmp", 0x64DFB50),
    (474, 2, ".rodata..Lanon", 0x938671),
    (496, 2, ".LCPI_0", 0x453530),
    (520, 4, "reset_counters", 0x5617FC0),
    (595, 4, "BuildHasher8hash_one", 0x4E52940),
    (1056, 2, ".LCPI_1", 0x451210),
    (1064, 2, ".LCPI_2", 0x450170),
    (1140, 4, "6insert", 0x4EF8440),
    (1238, 2, "$RF$T$u20$as$u20$core..fmt..Display", 0x4E395B0),
    (1253, 2, ".Lanon", 0x443C67),
    (1291, 2, "limited_display..LimitedDisplay", 0x582A220),
    (1303, 2, ".Lanon", 0x43B857),
    (1310, 2, "rel.ro..Lanon", 0x64B0C18),
    (1326, 9, "boundary6report", 0x64E0B18),
    (1384, 4, "6insert", 0x4EF8440),
    (1434, 4, "6insert", 0x4EF8A10),
    (1480, 9, "last_bucket_start_time", 0x64DFFE8),
    (1525, 4, "Output5write", 0x4E3E440),
    (1575, 9, "RawMutex9lock_slow", 0x64E01F8),
    (1591, 9, "RawMutex11unlock_slow", 0x64E0F38),
    (1660, 9, "14reserve_rehash", 0x64EBA00),
    (1726, 4, "_Unwind_Resume", 0x63F0A50),
    (1739, 9, "RawMutex11unlock_slow", 0x64E0F38),
    (1747, 9, "panic_in_cleanup", 0x64DF4C0),
)
DATA = {
    474: (".rodata", 14), 496: (".rodata", 16), 1056: (".rodata", 16),
    1064: (".rodata", 16), 1253: (".rodata", 43), 1303: (".rodata", 2),
    1310: (".data.rel.ro", 24),
}


def import_slot(image, mappings, slot, kind, symbol):
    info, addend = mappings[slot]
    names = list(image._symtab(".dynsym", ".dynstr"))
    require(0 <= (info >> 32) < len(names), "dynamic symbol index out of range")
    require((info & 0xffffffff, names[info >> 32][0], addend) == (kind, symbol, 0), "import slot")


def resume(image, entry):
    jump = compiler.read(image, ".plt", entry, 6)
    require(jump[:2] == bytes.fromhex("ff25"), "indirect PLT jump")
    slot = entry + 6 + struct.unpack_from("<i", jump, 2)[0]
    section = image.secs[".rela.plt"]
    raw = compiler.read(image, ".rela.plt", section["address"], section["size"])
    candidates = [(info, addend) for pos, info, addend in struct.iter_unpack("<QQq", raw) if pos == slot]
    require(len(candidates) == 1, "one PLT relocation")
    import_slot(image, {slot: candidates[0]}, slot, 7, "_Unwind_Resume")
    return slot


def extract(directory, mode):
    # This stage uses the compiler's ET_REL and linked Rust probe only.
    out = directory / mode
    obj, name, index, offset, size = compiler.one_symbol(
        out, "peer_counter.peer_counter.*.rcgu.o", "10peer_check17h")
    image = Image((out / "peer_counter").read_bytes())
    slots = compiler.dynamic(image)
    start = image.symbols[name]
    require(image.fdes[start]["end"] == start + size, "linked compiler extent")
    raw, fields = obj.body(index, offset, size)
    linked = bytearray(image.body(start, size))
    references, seen, data = [], {}, {}
    for addr, (kind, j, addend) in sorted(obj.relocations(index).items()):
        if not offset <= addr < offset + size:
            continue
        p = addr - offset
        require(kind in (2, 4, 9) and raw[p:p+4] == bytes(4), "ET_REL field")
        sym = obj.symbol(j)
        dest = compiler.linked_field(image, linked, start, p, addend)
        linked[p:p+4] = bytes(4)
        item = dict(offset=p, kind=kind, addend=addend, symbol=compiler.normalized(sym),
                    id=seen.setdefault(sym, len(seen)))
        if kind == 9:
            if sym == "memcmp":
                import_slot(image, slots, dest, 6, sym)
            else:
                require(slots[dest] == (8, image.symbols[sym]), "probe GOT binding")
        elif sym == "_Unwind_Resume":
            resume(image, dest)
        elif sym in image.symbols:
            require(dest == image.symbols[sym], "probe symbol")
        if kind == 4 and dest in image.fdes:
            item["callee_size"] = image.fdes[dest]["end"] - dest
        references.append(item)
        if mode == "no_minimum" or p not in DATA:
            continue
        section, n = DATA[p]
        datum = compiler.datum(image, slots, section, dest, n)
        _, _, source, origin, symbol_length = obj.syms[j]
        require(source > 0 and symbol_length in (0, n), "data origin")
        require(obj.section(source)[origin:origin+n].hex() == datum["hex"], "compiler datum")
        rels = obj.relocations(source)
        actual = [a - origin for a in rels if origin <= a < origin + n]
        require(actual == ([0] if p == 1310 else []), "ET_REL data pointers")
        if p == 1310:
            t, sym_index, delta = rels[origin]
            _, _, sub, off, _ = obj.syms[sym_index]
            path = obj.section(sub)[off + delta:off + delta + 33]
            require(t == 1 and datum["references"] == [dict(offset=0, kind=8, path=path.decode())],
                    "ET_REL Location path")
        data[str(p)] = datum
    require(raw == linked and fields == tuple((r["offset"], 4) for r in references),
            "compiler link outside relocation fields")
    return dict(symbol=compiler.normalized(name), body=raw.hex(), relocations=references,
                data=data, unwind=compiler.unwind(obj, index, offset, name, image, start))


def capture(directory):
    return {key: extract(directory, key) for key in ("main", "no_minimum", "wrong_threshold")}


def place(probe):
    # Input consists only of the Rust export and the field plan.
    body = bytearray.fromhex(probe["body"])
    require(len(body) == END - START, "STT_FUNC extent")
    rows = probe["relocations"]
    require(len(rows) == len(PLAN), "reference count")
    assigned = {}
    for row, (p, kind, fragment, dest) in zip(rows, PLAN):
        identity = assigned.setdefault(dest, len(assigned))
        require((row["offset"], row["kind"], row["addend"], row["id"]) == (p, kind, -4, identity)
                and row.get("width", 4) == 4 and fragment in row["symbol"], "symbol, kind or addend")
        require(body[p:p+4] == bytes(4), "unlinked placeholder")
        struct.pack_into("<i", body, p, dest + row["addend"] - (START + p))
    return bytes(body)


def check_frame(image, proof):
    require(image.fdes[START] == dict(start=START, end=END, fde=FDE, cie=CIE, lsda=LSDA),
            "target frame extent")
    target = image.frame(START)
    for key in ("range", "cie", "cfa", "lsda", "sites", "types", "personality", "filters"):
        value = target[key]
        if isinstance(value, bytes):
            value = value.hex()
        require(compiler.encoded(proof[key]) == compiler.encoded(value), "unwind " + key)
    require(image.cies[CIE]["personality_slot"] == 0x64EFA28, "personality")
    cie = bytearray.fromhex(proof["cie"])
    struct.pack_into("<i", cie, 19, 0x64EFA28 - CIE - 19)
    cfa = bytes.fromhex(proof["cfa"])
    fde = bytearray(struct.pack("<IIiI", 12 + len(cfa), FDE + 4 - CIE, START - FDE - 8,
                                proof["range"]) + cfa)
    struct.pack_into("<i", fde, 17, LSDA - FDE - 17)
    require(image._record_bytes(CIE) == cie and image._record_bytes(FDE) == fde,
            "placed CIE and FDE")
    table = bytes.fromhex(proof["table"])
    require(len(table) == 48 and compiler.read(image, ".gcc_except_table", LSDA, 48) == table,
            "LSDA including padding")
    return dict(fde=FDE, cie=CIE, lsda=LSDA, cie_size=len(cie), fde_size=len(fde),
                table_size=len(table), sites=len(proof["sites"]))


def check_edges(image, dynamic):
    for owner, site in CALLS:
        require(owner <= site and site + 5 <= image.fdes[owner]["end"], "caller extent")
        call = image.body(site, 5)
        require(call[0] == 0xe8 and site + 5 + struct.unpack_from("<i", call, 1)[0] == START,
                "caller edge")
    for slot, target in GOT.items():
        require(dynamic[slot] == (8, target), f"wrong GOT slot {slot:#x}")
    import_slot(image, dynamic, 0x64DFB50, 6, "memcmp")
    require(resume(image, 0x63F0A50) == 0x64EE178, "resume jump")
    for p, kind, fragment, dest in PLAN:
        if p not in DATA and kind != 9 and fragment != "_Unwind_Resume":
            require(dest in image.fdes, "direct function boundary")


def check_data(image, dynamic, exported):
    require(set(exported) == {str(k) for k in DATA}, "datum set")
    records, blob = [], bytearray()

    def add(address, section, source, rels):
        target = compiler.read(image, section, address, len(source))
        score = compare_data(source, target, rels, dynamic, address)
        require(score["raw_equal"], "data bytes")
        records.append(dict(address=address, section=section, size=len(source), source_offset=len(blob),
                            source_body_sha256=digest(source), target_body_sha256=digest(target),
                            relocations=rels, comparison=score))
        blob.extend(source)

    for pos, _, _, address in PLAN:
        if pos not in DATA:
            continue
        item = exported[str(pos)]
        source = bytes.fromhex(item["hex"])
        require((item["section"], len(source)) == DATA[pos], "data extent")
        rels = []
        if pos == 1310:
            require(len(item["references"]) == 1, "one path")
            ref = item["references"][0]
            require((ref["kind"], ref["offset"]) == (8, 0), "outer path reference")
            path = ref["path"].encode()
            require(len(path) == struct.unpack_from("<Q", source, 8)[0], "path length")
            add(0x4345EB, ".rodata", path, [])
            rels.append(dict(offset=0, kind=8, addend=0x4345EB))
        else:
            require(item["references"] == [], "unexpected pointers")
        add(address, item["section"], source, rels)
    return records, bytes(blob)


def controls(image, exports):
    main = exports["main"]
    small = exports["no_minimum"]
    size = len(bytes.fromhex(small["body"]))
    require(size == 1741 and small["unwind"]["range"] == size
            and len(small["relocations"]) == 24, "minimum control extent")
    bad = exports["wrong_threshold"]
    require({k for k in main if main[k] != bad[k]} == {"data"}, "threshold affects only data")
    require({k for k in main["data"] if main["data"][k] != bad["data"][k]} == {"496"},
            "threshold pair is the only changed datum")
    pair = bytes.fromhex(bad["data"]["496"]["hex"])
    require(pair == struct.pack("<dd", 0.02, 0.05), "wrong threshold probe")
    score = compare_data(pair, compiler.read(image, ".rodata", 0x453530, 16), [], {}, 0x453530)
    require(score["raw_difference_offsets"] == [6], "wrong threshold changed byte")
    return dict(no_minimum=dict(source_bytes=size, target_bytes=END-START,
                                aligned_byte_comparison=None), wrong_threshold=score)


def replay(image, exports):
    probe = exports["main"]
    placed = place(probe)
    obj = bytes.fromhex(probe["body"])
    target = image.body(START, END - START)
    score = compare(obj, target, probe["relocations"])
    require(score["relocation_qualified"] and placed == target, "placed peer operation")
    dynamic = compiler.dynamic(image)
    check_edges(image, dynamic)
    frame = check_frame(image, probe["unwind"])
    data, data_blob = check_data(image, dynamic, probe["data"])
    row = dict(start=START, end=END, callers=CALLS, source_offset=0,
               source_body_sha256=digest(placed), target_body_sha256=digest(target),
               object_sha256=digest(obj), before_placement=score, placed=compare(placed, target, []),
               bindings=[dict(offset=p, symbol_va=dest) for p, _, _, dest in PLAN], unwind=frame)
    results = dict(target_sha256=SHA256, compiler_sha256=digest(compiler.encoded(exports)),
                   records=[row], data=data, controls=controls(image, exports))
    return {"records.json": compiler.encoded(results), "bodies.bin": placed, "data.bin": data_blob}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, help="write one compiler export to stdout")
    parser.add_argument("--builds", type=Path, nargs=2, help="check two independent build.sh outputs")
    parser.add_argument("--output", type=Path, help="write replay to a fresh directory")
    args = parser.parse_args()
    if args.capture:
        sys.stdout.buffer.write(compiler.encoded(capture(args.capture)))
        return
    raw = (HERE / "compiler.json").read_bytes()
    if args.builds:
        for build in args.builds:
            require(compiler.encoded(capture(build)) == raw, "fresh peer compiler export")
        print("Two clean Rust builds agree with compiler.json")
    products = replay(load_target(), loads_evidence(raw))
    if args.output:
        args.output.mkdir()
    for name, blob in products.items():
        if args.output:
            (args.output / name).write_bytes(blob)
        else:
            require((HERE / name).read_bytes() == blob, "replay " + name)
        print(digest(blob), name)
    row = loads_evidence(products["records.json"])["records"][0]
    score = row["before_placement"]
    print(f"{START:#x} raw {score['raw_equal_bytes']}/{score['bytes']}, "
          f"fixed {score['equal_non_relocation_bytes']}/{score['non_relocation_bytes']}, "
          f"placed {row['placed']['raw_equal_bytes']}/{score['bytes']}")
    print("Three direct caller edges, 24 references, all unwind bytes, data and both controls passed")


if __name__ == "__main__":
    main()
