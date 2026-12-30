#!/usr/bin/env python3
"""RE-010. Rebuild the class-exemption predicate and resolve its tables, loads and calls."""
import argparse
import csv
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / "src/action-dispatch/src/checks"
ITER = HERE.parent / "RE-021-scaled-precompile-route-115/iterator-cases.json"
CALLS = HERE.parent / "RE-010-node115-dispatch-admission/calls.tsv"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


d = load("dispatch_switches_115", HERE.parent / "RE-010-node115-dispatch-switches/verify.py")
ranges = load("class_ranges_115", HERE / "ranges.py")
require = d.require
KEYS = 0x4200a50
SPECIAL = 0x4200710
WITHIN = 0x4200d90
METHODS = {
    KEYS: ("special_keys", "_ZN4keys7address17h", 825),
    SPECIAL: ("special_address", "_ZN7classes7special18is_special_address17h", 690),
    WITHIN: ("special_range", "_ZN7classes7special6within17h", 249),
}
TABLES = {KEYS: (0x7c7548, 30), WITHIN: (ranges.TABLE, 6)}
FLAGS = ["rustc", "+1.95.0", *d.FLAGS]
KEY_ARGS = ["--crate-name", "keys", "--crate-type", "rlib", "-Ccodegen-units=1",
            "--emit=obj=known.o,link=libkeys.rlib", "keys.rs"]
MAIN_ARGS = ["--crate-name", "classes", "--crate-type", "bin", "--emit=obj",
             "-Ccodegen-units=16", "-Clto=thin", "--extern", "keys=libkeys.rlib", "main.rs"]


def rebuild(sources):
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        folder = Path(tmp)
        for path in sources:
            (folder / path.name).write_bytes(path.read_bytes())
        for args in (KEY_ARGS, MAIN_ARGS):
            subprocess.run([*FLAGS, *args], check=True, cwd=folder)
        objects = [folder / "known.o", *folder.glob("classes.classes.*.rcgu.o")]
        result = {}
        for path in objects:
            obj = d.Object(path.read_bytes())
            for symbol, section, pos, size in obj.functions:
                for start, (_, prefix, _) in METHODS.items():
                    if not symbol.startswith(prefix):
                        continue
                    text = ".text." + symbol
                    body = obj.data[text]
                    require(obj.sections[section]["name"] == text and pos == 0 and size == len(body)
                            and start not in result, "source extent")
                    table, fields = [], []
                    if start in TABLES:
                        rodata = ".rodata." + symbol
                        require(obj.data[rodata] == bytes(4*TABLES[start][1]), "table width")
                        for off, kind, name, ad in obj.relocations(rodata):
                            require((off, kind, name) == (4*len(table), 2, text), "table relocation")
                            table.append(ad-off)
                    for off, info, ad in struct.iter_unpack("<QQq", obj.data[".rela" + text]):
                        name, idx, value, _ = obj.symbols[info >> 32]
                        field = dict(offset=off, kind=info & 0xffffffff, width=4,
                                     addend=ad, symbol=name)
                        if start == KEYS and name != ".rodata." + symbol:
                            section_name = obj.sections[idx]["name"]
                            require(section_name.startswith(".rodata."), "source literal section")
                            literal = obj.data[section_name][value:value+16]
                            require(len(literal) == 16, "short source literal")
                            field.update(section=section_name, value=value, literal=literal.hex())
                        else:
                            require(value == 0, "unexpected nonzero symbol")
                        fields.append(field)
                    result[start] = symbol, body, table, fields
        require(result.keys() == METHODS.keys(), "function set")
        return result


def data(image, addr, size):
    off = image.offset(addr)
    return image.blob[off:off+size]


def links(image):
    for slot, target in [(0x64e7a98, SPECIAL), (0x64e7140, KEYS)]:
        require(image.relative().get(slot) == target, "relative slot")
    imp, = [(kind, add, symbol) for pos, kind, add, symbol in image.relocations()
            if pos == ranges.SLOT]
    require(imp[:2] == (6, 0), "expected GLOB_DAT")
    sym = image.named[".dynsym"]["offset"] + 24*imp[2]
    at = image.named[".dynstr"]["offset"] + struct.unpack_from("<I", image.blob, sym)[0]
    require(image.blob[at:at+7] == b"memcmp\0", "memcmp import")
    start, end = image.exact_fde(0x2c206b0)
    op = d.decode(data(image, start, end-start), start)[0x2c2093a]
    require(op.mnemonic == "call" and d.dest(op) == 0x64e7a98, "class call")
    calls = []
    with CALLS.open() as f:
        for row in csv.DictReader(f, delimiter="\t"):
            require(int(row["arm"]) == len(calls), "arm order")
            va, = [int(q.split(">")[0], 16) for q in row["calls_va_to_target"].split()
                   if q.endswith(">0x2c206b0")]
            a, b = image.exact_fde(int(row["start"], 16))
            code = data(image, a, b-a)
            require(d.digest(code) == row["sha256"] and b == int(row["end"], 16), "wrapper")
            op = d.decode(code, a)[va]
            require(op.mnemonic == "call" and d.dest(op) == start, "central class check")
            calls.append(va)
    require(len(calls) == 92, "incomplete central set")
    return dict(central_calls=calls, check=start, call=0x2c2093a,
                slots={"0x64e7a98": SPECIAL, "0x64e7140": KEYS, "0x64dfb50": "memcmp"})


def operands(code, start):
    instructions = d.decode(code, start)
    sites = {}
    for at, ins in instructions.items():
        if "rip" in ins.op_str or (ins.mnemonic == "jmp" and ins.op_str == hex(WITHIN)):
            field = at + ins.size - 4
            dst = field + 4 + struct.unpack_from("<i", ins.bytes, ins.size-4)[0]
            sites[field-start] = (ins.mnemonic, dst)
    return instructions, sites


def check_fields(start, body, target, fields, symbols):
    source, source_sites = operands(body, start)
    ops, sites = operands(target, start)
    if start == SPECIAL:
        # The unlinked PLT32 tail jump has a zero displacement.
        end = start + len(body)
        require(source[end-5].bytes == b"\xe9" + bytes(4), "unlinked tail")
        source_sites[len(body)-4] = ("jmp", end)
        require(ops[0x420073d].op_str == "r15" and ops[0x420073d].mnemonic == "call",
                "enumerator call")
    count = {KEYS: 30, SPECIAL: 12, WITHIN: 4}[start]
    require(len(sites) == len(fields) == count and [f["offset"] for f in fields] ==
            list(source_sites), "relocation count or positions")
    if start != WITHIN:
        require(sites.keys() == source_sites.keys(), "relocation positions")
    links = []
    for field, (off, (op, va)) in zip(fields, sites.items(), strict=True):
        pos = field["offset"]
        require(field["width"] == 4 and field["addend"] == -4 and body[pos:pos+4] == bytes(4)
                and source_sites[pos][0] == op, "relocation shape")
        symbol = field["symbol"]
        if op == "lea":
            require(start in TABLES and va == TABLES[start][0], "jump table address")
            expected = (2, ".rodata." + symbols[start])
        elif op in ("movdqa", "movdqu"):
            require(start == KEYS and data_literal(field, va, op), "literal reference")
            expected = (2, symbol)
        elif op == "call":
            require(va == ranges.SLOT, "compare slot")
            expected = (9, "memcmp")
        elif op == "mov":
            require(start == SPECIAL and va == 0x64e7140, "enumerator slot")
            expected = (9, symbols[KEYS])
        else:
            require(start == SPECIAL and op == "jmp" and va == WITHIN, "tail destination")
            expected = (4, symbols[WITHIN])
        require((field["kind"], symbol) == expected, "relocation symbol")
        links.append([off, op, va])
    return ops, source, links


def data_literal(field, va, op):
    if op == "movdqa":
        require(va % 16 == 0, "unaligned vector")
    return (field["symbol"].startswith((".LCPI", ".rodata..Lanon.")) and
            field["section"].startswith(".rodata.") and len(bytes.fromhex(field["literal"])) == 16)


def key_cases(image, table, ops, fields, references):
    require(len(references) == len(table) == 30, "case count")
    loads = {field["offset"]: field for field in fields if "literal" in field}
    cases = []
    for index, (case, ref) in enumerate(zip(table, references, strict=True)):
        at = TABLES[KEYS][0] + 4*index
        require(ref["index"] == index and ref["table_entry_va"] == hex(at)
                and ref["table_entry_hex"] == data(image, at, 4).hex()
                and ref["case_va"] == hex(case), "iterator order")
        first = ops[case]
        pos = case + first.size
        if first.mnemonic == "pcmpeqd":
            require(first.op_str == "xmm0, xmm0", "ones")
            value, addr = bytes([255])*16, None
        else:
            require(first.mnemonic in ("movdqa", "movdqu"), "address load")
            addr = pos + struct.unpack_from("<i", first.bytes, first.size-4)[0]
            value = data(image, addr, 16)
            require(loads.pop(pos-4-KEYS)["literal"] == value.hex(), "literal value")
        store = ops[pos]
        tail = ops[pos + store.size]
        require(store.bytes == bytes.fromhex("660f7f4424e8") and tail.bytes[:4] ==
                bytes.fromhex("c74424f8") and tail.size == 8, "address construction")
        key = (value + tail.bytes[4:]).hex()
        require(ref["key_hex"] == key and ref["first_16_va"] == (hex(addr) if addr else None)
                and ref["case_bytes_hex"] == (first.bytes + store.bytes + tail.bytes).hex(),
                "key differs from independent extraction")
        cases.append(dict(index=index, case=case, first_16=addr, key=key))
    require(not loads, "unused literal")
    return cases


def verify(write=False, compile_again=False):
    image = d.read_target(d.NODE.read_bytes())
    dynamic = links(image)
    record_path, raw_path = HERE / "records.json", HERE / "rebuilt.hex"
    sources = [HERE / "main.rs", SRC / "keys.rs", SRC / "special.rs"]
    if write or compile_again:
        objects = rebuild(sources)
    else:
        raw = bytes.fromhex(raw_path.read_text(encoding="utf-8"))
        objects = {}
        for item in json.loads(record_path.read_text(encoding="utf-8"))["records"]:
            pos = item["source_offset"]
            objects[item["start"]] = (item["source_symbol"], raw[pos:pos+item["source_bytes"]],
                                      item["source_table_offsets"], item["relocations"])
    symbols = {a: row[0] for a, row in objects.items()}
    records, raw = [], bytearray()
    for start, (name, prefix, size) in METHODS.items():
        _, end = image.exact_fde(start)
        target = data(image, start, end-start)
        symbol, body, table, fields = objects[start]
        require(symbol.startswith(prefix) and end-start == size, "extent or symbol")
        ops, source, destinations = check_fields(start, body, target, fields, symbols)
        extra = {}
        if start in TABLES:
            base, n = TABLES[start]
            entries = [base + x for x, in struct.iter_unpack("<i", data(image, base, 4*n))]
            derived = [start + x for x in table]
            require(len(derived) == n and all(a in ops for a in entries)
                    and all(a in source for a in derived), "table boundary")
            extra.update(table_va=base, target_entries=entries)
            if start == KEYS:
                require(entries == derived, "jump order")
                extra["cases"] = key_cases(image, entries, ops, fields, json.loads(ITER.read_text(encoding="utf-8")))
            else:
                traces, skipped = ranges.run(target, ops, entries)
                other, unused = ranges.run(body, source, derived)
                require(traces == other and skipped == [0x4200df5, 0x4200df7] and not unused,
                        "range traces or coverage")
                extra.update(comparisons=traces, target_unreached=skipped, source_unreached=unused)
        if start == WITHIN:
            require(len(body) == 248, "range extent changed")
            result = dict(status="extent-mismatch", source_bytes=len(body), target_bytes=size,
                          relocation_qualified=False)
            print(name, len(body), "versus", size, "bytes. 42 paired range traces")
        else:
            result = d.compare(body, target, fields)
            require(result["relocation_qualified"], "instruction mismatch")
            print(name, hex(start), "raw", result["raw_equal_bytes"], "/", size,
                  "non-relocation", result["non_relocation_bytes"], "fields", len(fields))
        records.append(dict(name=name, start=start, end=end, file_offset=image.offset(start),
                            target_body_sha256=d.digest(target), source_symbol=symbol,
                            source_body_sha256=d.digest(body), source_offset=len(raw),
                            source_bytes=len(body), relocations=fields, source_table_offsets=table,
                            target_operands=destinations, comparison=result, **extra))
        raw.extend(body)
    packet = dict(target_sha256=d.SHA, flags=FLAGS, keys=KEY_ARGS, main=MAIN_ARGS,
                  capstone=d.capstone.__version__, dynamic=dynamic,
                  inputs={str(p.relative_to(ROOT)): d.digest(p.read_bytes())
                          for p in [*sources, CALLS, ITER]}, records=records)
    for path, text in [(record_path, json.dumps(packet, indent=2) + "\n"),
                       (raw_path, "\n".join(raw[i:i+64].hex() for i in range(0, len(raw), 64)) + "\n")]:
        if write:
            path.write_text(text, encoding="utf-8")
        else:
            require(path.read_text(encoding="utf-8") == text, f"{path.name} differs")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    verify(args.write, args.rebuild)
