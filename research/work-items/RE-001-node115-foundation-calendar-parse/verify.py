"""Trace the integrated formatted-time parser, its three calls and their relocations on node #115."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
shared = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-bucket-timestamp/verify.py"))
from census import ar_members
from elf_index import sections
load_image, read_at, prepare, code_symbol, symbol_label, compare, require = (
    shared[n] for n in ("load_image", "read_at", "prepare", "code_symbol", "symbol_label", "compare", "require")
)
PARSER, INNER, CONVERT, ERROR = 0x1567800, 0x161ffc0, 0x1627e60, 0x14cca60
HOUR, CLOCK, NOW = 0x1567ad0, 0x1567a40, 0x1629690
TEMPLATE = b"%Y%m%d-%H%M"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def allocator_body(deps, image):
    archive, = deps.glob("libtikv_jemalloc_sys-*.rlib")
    obj, = [data for name, data in ar_members(archive.read_bytes()) if name == "jemalloc.pic.o"]
    secs = sections(obj)
    by_name = {s["name"]: obj[s["offset"]:s["offset"]+s["size"]] for s in secs}
    strings = by_name[".strtab"]
    indices = []
    for n, info, _, s, off, size in struct.iter_unpack("<IBBHQQ", by_name[".symtab"]):
        if info & 15 == 2 and strings[n:strings.index(0, n)] == b"_rjem_sdallocx":
            indices.append((s, off, size))
    (section, offset, size), = indices
    src = by_name[secs[section]["name"]][offset:offset+size]
    start, end = image.exact_fde(0x635de30)
    require(image.relative().get(0x64df4a0) == start, "sdallocx slot")
    return dict(slot="0x64df4a0", target=hex(start), source_symbol="_rjem_sdallocx",
                source_size=size, target_size=end-start, source_hash=sha(src),
                target_hash=sha(read_at(image,start,end-start)))


def disp(image, address):
    return address + 4 + struct.unpack("<i", read_at(image, address, 4))[0]


def imported_data_symbol(image, slot):
    for address, kind, _, index in image.relocations():
        if address == slot and kind == 6:
            row = image.named[".dynsym"]["address"] + index * 24
            name, = struct.unpack("<I", read_at(image, row, 4))
            begin = image.offset(image.named[".dynstr"]["address"] + name)
            return bytes(image.blob[begin:image.blob.index(0, begin)]).decode()
    raise ValueError("unresolved GLOB_DAT import")


def target_checks(image):
    relative = image.relative()
    require(image.exact_fde(0x4491d50)[1] == 0x4492f07, "parser caller FDE")
    require(read_at(image, 0x449204b, 6) == b"\x41\xb8\x0b\0\0\0", "format length")
    require(read_at(image, 0x4492057, 3) == b"\x48\x8d\x0d"
            and disp(image, 0x449205a) == 0x7d2749 and read_at(image, 0x7d2749, 11) == TEMPLATE, "format string")
    require(read_at(image, 0x449205e, 2) == b"\xff\x15" and disp(image, 0x4492060) == 0x64e1258
            and relative.get(0x64e1258) == PARSER, "parser caller slot")
    require(relative.get(0x64e0f58) == HOUR and read_at(image, HOUR+5, 9) == bytes.fromhex("8b4f0481f900100e00")
            and read_at(image, HOUR+35, 6) == bytes.fromhex("81f9905f0100"), "hour word or range checks")
    require(image.location(0x63fe660, relative) == ("base/src/time.rs", 57, 44)
            and image.location(0x63fe678, relative) == ("base/src/time.rs", 57, 54), "hour unwrap locations")
    require(disp(image, 0x1567b0b) == 0x63fe860 and disp(image, 0x1567b12) == 0x63fe660
            and disp(image, 0x1567b5c) == 0x63fe8e0 and disp(image, 0x1567b63) == 0x63fe678, "hour panic binding")
    require(disp(image, 0x1567b3f) == 0x436682
            and read_at(image, 0x436682, 22) == b"\x13hour out of range: \xc0\0", "hour diagnostic")
    require(disp(image, 0x1567b49) == 0x150d950 and relative.get(0x64e0ac0) == 0x1686ad0,
            "hour error helper or u8 formatter")


def body_record(image, va, name, funcs):
    build, _ = funcs[name]
    source, masks = build.functions[name]
    _, end = image.exact_fde(va)
    target = read_at(image, va, end-va)
    metrics = compare(source, target, masks) if len(source) == len(target) else None
    return dict(start=va, end=end, symbol=symbol_label(name), source_size=len(source),
                source_body_sha256=sha(source), target_body_sha256=sha(target),
                target_hex=target.hex(), relocations=masks, comparison=metrics), source


def source_data(funcs):
    exports = {}
    for build in {b for b, _ in funcs.values()}:
        for name, section, offset in build.symbols:
            if section.startswith((".rodata", ".data.rel.ro")):
                exports[name] = (build, section, offset)
    return exports


def path_tail(path):
    if "/src/" in path:
        return "src/" + path.rsplit("/src/", 1)[1]
    return path


def location(image, dest, build, section, offset, exports):
    size, line, col = struct.unpack_from("<QII", build.data[section], offset+8)
    path, tline, tcol = image.location(dest, image.relative())
    (_, kind, addend, (symbol, pathsec, pos)), = [r for r in build.operands(section) if r[0] == offset]
    require(kind == 1, "Location path relocation")
    if not pathsec:
        build, pathsec, pos = exports[symbol]
    own = build.data[pathsec][pos+addend:pos+addend+size].decode()
    return dict(target=[path_tail(path), tline, tcol], source=[path_tail(own), line, col])


def jump_table(image, table, build, section, parent, parent_symbol):
    result = []
    for off, kind, addend, (name, text_sec, value) in build.operands(section):
        require(kind == 2 and code_symbol(build, name, text_sec) == parent_symbol, "jump table owner")
        encoded, = struct.unpack("<i", read_at(image, table+off, 4))
        require(encoded == parent + value + addend - (table+off), "jump table offset")
        result.append([off, encoded])
    require([r[0] for r in result] == list(range(0, len(build.data[section]), 4)), "jump table extent")
    return dict(address=hex(table), signed_offsets=result)


def bindings(image, parent, name, funcs, exports):
    build, section = funcs[name]
    edges = []
    tables = {}
    for pos, kind, addend, (label, sec, value) in build.operands(section):
        dest = disp(image, parent+pos)
        edge = dict(offset=pos, linked_address=hex(dest))
        edges.append(edge)
        # For section-symbol PC32 operands the encoded target can select a subtable.
        owner = build
        if not sec and label in exports:
            owner, sec, value = exports[label]
        if kind == 2 and sec.startswith(".rodata"):
            if list(owner.operands(sec)):
                table = dest - (value+addend+4)
                if table not in tables:
                    tables[table] = jump_table(image, table, owner, sec, parent, name)
                edge.update(jump_table=hex(table), subtable_offset=dest-table)
            else:
                literal = owner.data[sec][value+addend+4:]
                require(literal and literal == read_at(image, dest, len(literal)), "parser literal")
                edge["literal_hex"] = literal.hex()
        elif kind == 2 and sec.startswith(".data.rel.ro"):
            edge["location"] = location(image, dest, owner, sec, value+addend+4, exports)
        else:
            require(kind in (2, 4, 9) and addend == -4, "unexpected call or callback relocation")
            callee = image.relative().get(dest) if kind == 9 else dest
            label = code_symbol(build, label, sec)
            edge["source_symbol"] = symbol_label(label)
            edge["target_function"] = hex(callee) if callee is not None else None
            if callee is None:
                require(kind == 9 and imported_data_symbol(image, dest) == label, "GOT import")
                edge["import"] = label
            elif label == "_Unwind_Resume":
                require(kind == 4 and shared["plt_import"](image, dest) == label, "unwind PLT import")
                edge["import"] = label
            if label in funcs and callee in image.fde_ends:
                candidate, _ = body_record(image, callee, label, funcs)
                cmp = candidate["comparison"]
                edge.update(source_size=candidate["source_size"], target_size=candidate["end"]-callee,
                            source_sha256=candidate["source_body_sha256"], target_sha256=candidate["target_body_sha256"],
                            qualified=bool(cmp and cmp["relocation_qualified"]))
    return edges, list(tables.values())


def verify(image, funcs):
    target_checks(image)
    exports = source_data(funcs)
    parser, = [n for n in funcs if "19parse_calendar_time" in n]
    hour, = [n for n in funcs if "13calendar_hour" in n]
    clock, = [n for n in funcs if "7utc_now" in n]
    build, sec = funcs[parser]
    callees = []
    for (pos, kind, addend, (name, s, _)), (site, rtype, address, va, token) in zip(build.operands(sec), [
        (262, 4, INNER, INNER, "parse_internal"),
        (307, 9, 0x64e1260, CONVERT, "to_naive_datetime_with_offset"),
        (385, 4, ERROR, ERROR, "4from"),
    ], strict=True):
        require((pos, kind, addend) == (site, rtype, -4) and token in name
                and disp(image, PARSER+site) == address, "parser call binding")
        if kind == 9:
            require(image.relative().get(address) == va, "parser GOT target")
        callees.append((va, code_symbol(build, name, s)))
    build, sec = funcs[clock]
    (pos, kind, addend, (now, _, _)), = list(build.operands(sec))
    require((pos, kind, addend) == (2,9,-4) and "3utc3Utc3now" in now and
            disp(image, CLOCK+2) == 0x64e0990 and image.relative().get(0x64e0990) == NOW, "clock slot")
    rows = []
    rebuilt = bytearray()
    for va, name in [(PARSER, parser), *callees, (HOUR, hour), (CLOCK, clock), (NOW, now)]:
        row, source = body_record(image, va, name, funcs)
        row["source_offset"] = len(rebuilt)
        rebuilt.extend(source)
        if va in (PARSER, INNER, CONVERT, ERROR, CLOCK):
            require(row["comparison"] and row["comparison"]["relocation_qualified"], "body mismatch at "+hex(va))
            row["bindings"], row["jump_tables"] = bindings(image, va, name, funcs, exports)
        rows.append(row)
    return dict(target_sha256=shared["SHA256"], caller=hex(0x449205e), format=TEMPLATE.decode(), records=rows), bytes(rebuilt)


EXPECTED_VALIDATION_TXT_EXACT = ['0x1567800: 389/400 raw, qualified=True', '0x161ffc0: 2896/3098 raw, qualified=True', '0x1627e60: 1607/1639 raw, qualified=True', '0x14cca60: 33/41 raw, qualified=True', '0x1567ad0: rebuilt 188 bytes, target 196 bytes', '0x1567a40: 2/6 raw, qualified=True', '0x1629690: rebuilt 264 bytes, target 261 bytes', 'Rejected mutation at 0x7d2749: format string', 'Rejected mutation at 0x1567906: parser call binding', 'Rejected mutation at 0x46b0bc: jump table offset', 'Rejected mutation at 0x1567ad9: hour word or range checks', '0x1567800: 389/400 raw, qualified=True', '0x161ffc0: 2896/3098 raw, qualified=True', '0x1627e60: 1607/1639 raw, qualified=True', '0x14cca60: 33/41 raw, qualified=True', '0x1567ad0: rebuilt 188 bytes, target 196 bytes', '0x1567a40: 2/6 raw, qualified=True', '0x1629690: rebuilt 264 bytes, target 261 bytes', 'Rejected mutation at 0x7d2749: format string', 'Rejected mutation at 0x1567906: parser call binding', 'Rejected mutation at 0x46b0bc: jump table offset', 'Rejected mutation at 0x1567ad9: hour word or range checks', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 11 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s', 'test result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test calendar_parser_consumes_the_entire_input_and_preserves_parse_error_kinds ... ok', 'test result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', 'Lock tracking integration, compiler output from two fresh compilations', '0x1567800: 389/400 raw, qualified=True', '0x161ffc0: 2896/3098 raw, qualified=True', '0x1627e60: 1607/1639 raw, qualified=True', '0x14cca60: 33/41 raw, qualified=True', '0x1567ad0: rebuilt 195 bytes, target 196 bytes', '0x1567a40: 2/6 raw, qualified=True', '0x1629690: rebuilt 264 bytes, target 261 bytes', 'Rejected mutation at 0x7d2749: format string', 'Rejected mutation at 0x1567906: parser call binding', 'Rejected mutation at 0x46b0bc: jump table offset', 'Rejected mutation at 0x1567ad9: hour word or range checks', '0x1567800: 389/400 raw, qualified=True', '0x161ffc0: 2896/3098 raw, qualified=True', '0x1627e60: 1607/1639 raw, qualified=True', '0x14cca60: 33/41 raw, qualified=True', '0x1567ad0: rebuilt 195 bytes, target 196 bytes', '0x1567a40: 2/6 raw, qualified=True', '0x1629690: rebuilt 264 bytes, target 261 bytes', 'Rejected mutation at 0x7d2749: format string', 'Rejected mutation at 0x1567906: parser call binding', 'Rejected mutation at 0x46b0bc: jump table offset', 'Rejected mutation at 0x1567ad9: hour word or range checks', '', 'Replays after file timestamp integration', '0x1567800: 389/400 raw, qualified=True', '0x161ffc0: 2896/3098 raw, qualified=True', '0x1627e60: 1607/1639 raw, qualified=True', '0x14cca60: 33/41 raw, qualified=True', '0x1567ad0: rebuilt 188 bytes, target 196 bytes', '0x1567a40: 2/6 raw, qualified=True', '0x1629690: rebuilt 264 bytes, target 261 bytes', 'Rejected mutation at 0x7d2749: format string', 'Rejected mutation at 0x1567906: parser call binding', 'Rejected mutation at 0x46b0bc: jump table offset', 'Rejected mutation at 0x1567ad9: hour word or range checks', '0x1567800: 389/400 raw, qualified=True', '0x161ffc0: 2896/3098 raw, qualified=True', '0x1627e60: 1607/1639 raw, qualified=True', '0x14cca60: 33/41 raw, qualified=True', '0x1567ad0: rebuilt 188 bytes, target 196 bytes', '0x1567a40: 2/6 raw, qualified=True', '0x1629690: rebuilt 264 bytes, target 261 bytes', 'Rejected mutation at 0x7d2749: format string', 'Rejected mutation at 0x1567906: parser call binding', 'Rejected mutation at 0x46b0bc: jump table offset', 'Rejected mutation at 0x1567ad9: hour word or range checks', '', 'With numeric paths included, two builds', '0x1567800: 389/400 raw, qualified=True', '0x161ffc0: 2896/3098 raw, qualified=True', '0x1627e60: 1607/1639 raw, qualified=True', '0x14cca60: 33/41 raw, qualified=True', '0x1567ad0: rebuilt 195 bytes, target 196 bytes', '0x1567a40: 2/6 raw, qualified=True', '0x1629690: rebuilt 264 bytes, target 261 bytes', 'Rejected mutation at 0x7d2749: format string', 'Rejected mutation at 0x1567906: parser call binding', 'Rejected mutation at 0x46b0bc: jump table offset', 'Rejected mutation at 0x1567ad9: hour word or range checks', '0x1567800: 389/400 raw, qualified=True', '0x161ffc0: 2896/3098 raw, qualified=True', '0x1627e60: 1607/1639 raw, qualified=True', '0x14cca60: 33/41 raw, qualified=True', '0x1567ad0: rebuilt 195 bytes, target 196 bytes', '0x1567a40: 2/6 raw, qualified=True', '0x1629690: rebuilt 264 bytes, target 261 bytes', 'Rejected mutation at 0x7d2749: format string', 'Rejected mutation at 0x1567906: parser call binding', 'Rejected mutation at 0x46b0bc: jump table offset', 'Rejected mutation at 0x1567ad9: hour word or range checks']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("deps", type=Path)
    ap.add_argument("--save", action="store_true")
    ap.add_argument("--controls", action="store_true")
    args = ap.parse_args()
    funcs = prepare(args.deps, "foundation_calendar_replay", ("node115_base", "chrono", "anyhow", "std", "core"))
    image = load_image()
    result, body = verify(image, funcs)
    result["allocator"] = allocator_body(args.deps, image)
    for row in result["records"]:
        m = row["comparison"]
        print(f"{row['start']:#x}: " + (f"{m['raw_equal_bytes']}/{m['bytes']} raw, qualified={m['relocation_qualified']}"
              if m else f"rebuilt {row['source_size']} bytes, target {row['end']-row['start']} bytes"))
    for name, content in {"records.json":json.dumps(result,indent=2)+"\n","rebuilt.hex":body.hex()+"\n"}.items():
        if args.save:
            (HERE/name).write_text(content)
        else:
            require((HERE/name).read_text() == content, "saved result differs: "+name)
    if args.controls:
        image.blob = bytearray(image.blob)
        for va, message in [(0x7d2749, "format string"), (PARSER+262,"parser call binding"),
                            (0x46b0bc,"jump table offset"), (HOUR+9,"hour word or range checks")]:
            off = image.offset(va)
            image.blob[off] ^= 1
            try:
                verify(image, funcs)
            except ValueError as err:
                require(message in str(err), "wrong control failure")
                print(f"Rejected mutation at {va:#x}: {err}")
            else:
                raise ValueError(f"accepted mutation at {va:#x}")
            finally:
                image.blob[off] ^= 1


if __name__ == "__main__":
    main()
