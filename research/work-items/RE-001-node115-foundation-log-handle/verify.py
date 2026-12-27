"""RE-001 #3906. Verify the #115 log constructor, its bindings and unwind behavior."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / "tools"), str(HERE)]
from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from byte_progress import compare, digest, require
from trace_log import START, SETTINGS, TABLE, exercise
from x86_115 import load_image, SHA256

Build = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-map-call-bindings/verify.py"))["Build"]
prior = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-message-init/critical/verify.py"))
read, fields, destination = (prior[k] for k in ("read", "fields", "destination"))
END, ERROR = 0x15A6674, 0x15AE5B0
EDGES = [
    (26, 9, 0x64E0990), (44, 9, 0x64E0AB8), (71, 4, 0x15A3B90),
    (88, 2, 0x63FFD20), (100, 2, 0x63FFD10), (136, 9, 0x64E1488),
    (248, 2, 0x465AB7), (255, 2, 0x63FC160), (266, 9, 0x64DF770),
    (275, 2, 0x468B3F), (282, 2, 0x63FFE60), (289, 2, 0x63FFD30),
    (305, 9, 0x64DF6A0), (325, 4, TABLE), (333, 9, 0x64DF4C0),
    (344, 4, SETTINGS), (352, 4, 0x63F0A50),
]
SLOTS = {
    0x64E0990: ("6chrono6offset3utc3Utc3now17h", 0x1629690, 261),
    0x64E0AB8: ("13NaiveDateTime18checked_add_offset17h", 0x1629FB0, 428),
    0x64E1488: ("6log4rs6config11init_config17h", 0x474F6A0, 351),
    0x64DF770: ("4core6option13expect_failed", 0x1680BD0, 52),
    0x64DF6A0: ("4core6result13unwrap_failed", 0x1680C30, 82),
    0x64DF4C0: ("4core9panicking16panic_in_cleanup", 0x1680CAB, 20),
}
STRINGS = {248: b"Local time out of range for `NaiveDateTime`",
           275: b"called `Result::unwrap()` on an `Err` value"}
REGIONS = [[19, 75, 337, 0], [129, 140, 311, 0], [245, 270, 337, 0],
           [272, 309, 311, 0], [319, 329, 331, 1], [329, 356, None, 0]]


def check_code(raw, linked, masks):
    require(len(raw) == END-START and len(masks) == len(EDGES), "extent or operand count")
    for field, (p, kind, va) in zip(masks, EDGES, strict=True):
        require(field == dict(offset=p, kind=kind, addend=12 if p == 88 else -4), "operand")
        require(raw[p:p+4] == bytes(4), "unplaced field")
        require(destination(START, linked, field) == va, f"destination {p}")
    result = compare(raw, linked, masks)
    require(result["relocation_qualified"] and result["raw_equal_bytes"] == 290, "constructor")
    return result


def table(im, address, expected, pointers):
    require(read(im, address, 32) == expected and
            [im.relative().get(i) for i in range(address, address+32, 8)] == pointers,
            f"table {address:#x}")


def callers(im):
    # Incoming settings, the 136-byte output copy and two independent
    # sentinel checks in the configuration builder.
    sites = {
        0x1544DF4: "488dbc2420010000488db42498000000e807170600488dbc2498000000488db42420010000ba88000000ff15e4a6f904",
        0x15A3BD5: "48bd0000000000000080",
        0x15A3C62: "488b461848898424a0020000488b46204889842490020000488b46284889842400020000488b064889842498020000488b460848898424800200004889b424b8020000488b46104889842488020000",
        0x15A3F15: "4839ac24a00200007561",
        0x15A4216: "4839ac24980200007556",
        # The schema formatter pairs both slots with the same vtable.
        0x1544284: "488b07488d484e488d5018488d704c488d784d4c8d40484c8d48304c894c241048894c2418488d0d389ceb0448894c24204c8d7424284889442428488d05429ceb044889442430488d5c243848895424384889442440",
        0x1552520: "31c0483b077126498b3f498b4708488b4018488d35877bf0feba04000000",
        0x155255D: "488d354c7af0feba04000000",
        0x15525AA: "e8b1e2faff",
        0x1500860: "4889f2488b07488b7808488b7010ff258ceefd04",
    }
    for pc, h in sites.items():
        require(read(im, pc, len(h)//2).hex() == h, f"caller {pc:#x}")
    require(im.fde(0x1544E04) == (0x1544B00, 0x1545388), "incoming caller")
    require(prior["prior"]["entry"]["liner"]["imports"](im)[0x64DF508] == "memcpy", "output copy")
    require(read(im, 0x4670D9, 17) == b"err_flnstdout_fln" and
            read(im, 0x45A0C0, 4) == b"None" and read(im, 0x459FB0, 4) == b"Some"
            and im.relative()[0x64DF700] == 0x1689750, "optional string formatter")
    table(im, 0x63FDF08, struct.pack("<4Q", 0, 24, 8, 0), [0x154F770, None, None, 0x1552510])
    return {hex(pc): h for pc, h in sites.items()}


def location(im, obj, key, va):
    (p, k, addend, (_, path, value)), = obj.operands(key)
    zero, size, line, col = struct.unpack("<QQII", obj.data[key])
    require((p, k, zero) == (0, 1, 0), "location pointer")
    start = addend + value
    source = obj.data[path][start:start+size].decode()
    target = im.location(va, im.relative())
    if va == 0x63FC160:
        suffix = "chrono-0.4.38/src/datetime/mod.rs"
        require(source.endswith(suffix) and (line, col) == (579, 14) and
                target == ("/home/ubuntu/hl/code_Mainnet/z_vendor/chrono/src/datetime/mod.rs", 579, 14),
                "chrono expect")
        source = suffix
    else:
        require(target == ("base/src/log/handle.rs", 41, 49) and source == "driver.rs"
                and (HERE/source).read_text().splitlines()[line-1][col-1:] == "unwrap();",
                "registration unwrap")
    return dict(source=[source, line, col], target=list(target))


def auxiliary(im, obj, section, addr):
    size = {ERROR: 293, TABLE: 274, SETTINGS: 109}[addr]
    raw = obj.data[section]
    require(im.exact_fde(addr) == (addr, addr+size), "helper FDE")
    linked = read(im, addr, size)
    masks = fields(obj, section)
    result = compare(raw, linked, masks)
    require(result["relocation_qualified"], "helper body")
    dests = [destination(addr, linked, field) for field in masks]
    if addr == ERROR:
        require(dests == [0x468C3F, 0x46E7C4, 0x15EB8A0, 0x46E7C5,
                          0x64078F8, 0x15EB8A0, 0x46E7C2, 0x46E84D], "debug references")
        _, _, _, (_, label, _) = next(obj.operands(section))
        require(obj.data[label] == read(im, dests[0], 14) == b"SetLoggerError", "error type")
    else:
        require(dests == [0x64DF4A0] * (2 if addr == TABLE else 3)
                and im.relative()[0x64DF4A0] == 0x635DE30, "deallocator")
        for _, k, addend, (sym, _, val) in obj.operands(section):
            require((k, addend, sym, val) == (9, -4, "_rjem_sdallocx", 0), "allocator symbol")
    return dict(address=addr, source_hex=raw.hex(), target_body_sha256=digest(linked),
                comparison=result, relocations=masks, destinations=dests)

def bind(im, obj, section, units):
    refs = im.relative()
    bindings = []
    for (_, kind, va), (p, _, addend, (name, key, value)) in zip(
            EDGES, obj.operands(section), strict=True):
        require(value == 0, "symbol offset")
        row = dict(offset=p, symbol=name, destination=va)
        if kind == 9:
            label, dest, length = SLOTS[va]
            require(label in name and refs[va] == dest and
                    im.exact_fde(dest) == (dest, dest+length), "GOT binding")
            row.update(resolved=dest, size=length)
        elif p == 71:
            require("8logprobe9configure17h" in name and key in obj.data and
                    im.exact_fde(va) == (va, 0x15A6509), "configuration builder")
            row.update(scope="ABI only", target_body_sha256=digest(read(im, va, 0x15A6509-va)))
        elif p in (88, 100):
            (at, k, a, (_, controls, val)), = obj.operands(key)
            require((at, k, a, val) == (0, 1, 0, 0) and va-addend-4 == 0x63FFD10,
                    "descriptor pointer")
            table(im, 0x63FFD10, bytes(32), [0x450150, None, None, None])
            require(obj.data[key] == bytes(32) and obj.data[controls] ==
                    read(im, 0x450150, 16) == b"\xff"*16, "empty group")
            row.update(controls=0x450150, data_offset=addend+4)
        elif p in STRINGS:
            require(obj.data[key] == read(im, va, 43) == STRINGS[p], "failure text")
            row.update(text=STRINGS[p].decode())
        elif p in (255, 289):
            row.update(location=location(im, obj, key, va))
        elif p == 282:
            (at, k, a, (sym, sec, val)), = obj.operands(key)
            layout = struct.pack("<4Q", 0, 0, 1, 0)
            require((at, k, a, val) == (24, 1, 0, 0) and obj.data[key] == layout
                    and "log..SetLoggerError" in sym, "error vtable")
            table(im, va, layout, [None, None, None, ERROR])
            row.update(formatter=auxiliary(im, obj, sec, ERROR))
        elif p in (325, 344):
            fragment = "hashbrown..raw..RawTable" if p == 325 else "log_settings..LogSettings"
            require(fragment in name, "cleanup symbol")
            b, sec = (obj, key) if key else units[name]
            row.update(cleanup=auxiliary(im, b, sec, va))
        else:
            require(p == 352 and name == "_Unwind_Resume", "unwind import")
            row.update(slot=prior["unwind_resume"](im, va))
        bindings.append(row)
    require(bindings[3]["symbol"] == bindings[4]["symbol"], "shared descriptor")
    return bindings


def exception_table(im, obj, name):
    secs = sections(im.blob)
    fde, = [f for f in eh_frame_records(im.blob, secs)[1] if f["start"] == START]
    sites = parse_lsda(im.blob, secs, fde)
    regions = [[e["start"]-START, e["end"]-START, e["landing"] and e["landing"]-START,
                e["action"]] for e in sites]
    section = ".gcc_except_table." + name
    data = obj.data[section]
    require(not list(obj.operands(section)) and len(data) == 48 and
            data == read(im, fde["lsda"], 48) and regions == REGIONS, "unwind data")
    return dict(address=fde["lsda"], bytes=data.hex(), regions=regions), sites


def prior_table(im, cleanup):
    packet = HERE.parent / "RE-002-i3929-harness-same-extent-wave2"
    old = json.loads((packet / "census.json").read_bytes())["records"][17]
    src = (packet / "bodies.bin").read_bytes()[3450:3724]
    linked = read(im, TABLE, 274)
    require(old["start"] == TABLE and old["source_offset"] == 3450 and
            digest(src) == old["source_body_sha256"] and
            digest(linked) == old["target_body_sha256"], "original candidate")
    require(old["relocations"] == [dict(m, width=4) for m in cleanup["relocations"]],
            "keep old mask")
    diff = compare(src, linked, old["relocations"])
    require(diff["non_relocation_difference_offsets"] == [122, 154, 163, 175, 183, 200, 207, 223]
            and cleanup["comparison"]["raw_equal_bytes"] == 266, "table improvement")
    return dict(id=old["id"], source_body_sha256=digest(src), comparison=diff)


def negative(linked):
    doc = json.loads((HERE / "rejected.json").read_bytes())
    base = doc["baseline"]
    old = bytes.fromhex(base["cleanup"]["raw"])
    owner = base["constructor"]
    masks = [dict(offset=p, kind=k, addend=a) for p, k, a, _ in owner["relocs"]]
    check_code(bytes.fromhex(owner["raw"]), linked, masks)
    require(base["cleanup"]["start"] == SETTINGS and len(old) == 74
            and owner["start"] == START, "baseline cleanup extent")
    raw = bytes.fromhex(doc["raw"])
    mask = {p+i for p, *_ in doc["relocs"] for i in range(4)}
    diff = [i for i, (x, y) in enumerate(zip(raw, linked)) if i not in mask and x != y]
    require(doc["target_sha256"] == SHA256 and doc["start"] == START and
            len(raw) == 433 and len(diff) == 279 and diff == doc["differences"],
            "generic callback rejection")
    return dict(extent=len(raw), unequal_in_overlap=len(diff), sha256=digest(raw))


EXPECTED_OFFLINE_LOG_SHA256 = 'e42635e6a778fa11f7604447bcb982d9ece0391bed4359daf36de69ce99ef86b'

def offline_log_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_OFFLINE_LOG_SHA256 else 'offline.log'


def verify(im, directory):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log', 'rb').read()):
        raise AssertionError('offline.log exact mismatch')
    units = {}
    for path in sorted(directory.glob("logprobe-*.logprobe.*.rcgu.o")):
        unit = Build(path.read_bytes())
        for name, key, value in unit.symbols:
            if key.startswith(".text.") and not value and name in unit.functions:
                require(name not in units, "duplicate unit, use a clean build")
                units[name] = unit, key
    name, = [n for n in units if "8logprobe8open_log17h" in n]
    obj, section = units[name]
    raw = obj.data[section]
    require(im.exact_fde(START) == (START, END), "owner FDE")
    linked = read(im, START, END-START)
    masks = fields(obj, section)
    metrics = check_code(raw, linked, masks)
    bindings = bind(im, obj, section, units)
    unwind, sites = exception_table(im, obj, name)
    doc = dict(target_sha256=SHA256, start=START, end=END, symbol=name,
               source_body_sha256=digest(raw), target_body_sha256=digest(linked),
               comparison=metrics, relocations=masks, bindings=bindings, unwind=unwind,
               callers=callers(im), target_hex=linked.hex(), behavior=exercise(im, sites),
               rejected=negative(linked), prior_table=prior_table(im, bindings[13]["cleanup"]))
    return doc, raw


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    doc, code = verify(load_image(), args.directory)
    for filename, content in [("records.json", (json.dumps(doc, indent=2)+"\n").encode()),
                              ("bodies.bin", code),
                              ("table.bin", bytes.fromhex(doc["bindings"][13]["cleanup"]["source_hex"]))]:
        path = HERE / filename
        if args.save:
            path.write_bytes(content)
        else:
            require(path.read_bytes() == content, filename)
    print("node115", SHA256)
    print("0x15a6510..0x15a6674", {k: v for k, v in doc["comparison"].items()
                                 if not isinstance(v, list)})
    print("17 destination checks, 48 LSDA bytes, six regions, two drops, SetLoggerError Debug")
    print("interpreted", {k: v for k, v in doc["behavior"].items() if k != "rows"})
    print("0x1553530 old differences", doc["prior_table"]["comparison"]["non_relocation_difference_offsets"])
    print("0x1553530 new differences", doc["bindings"][13]["cleanup"]["comparison"]["non_relocation_difference_offsets"])
    print("rejected", doc["rejected"])
