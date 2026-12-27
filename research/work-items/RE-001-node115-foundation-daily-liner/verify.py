"""Bind node #115 stream rotation, its date formatter and registration name callbacks."""
import argparse
from copy import copy
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
cal = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-calendar-parse/verify.py"))
bucket = cal["shared"]
from bole_rate115 import SHA256, load_image
from byte_progress import compare, require

Build, read_at, symbol = (bucket[k] for k in ("Build", "read_at", "code_symbol"))
ROTATE, DATE, HOUR, FMT = 0x1546570, 0x150ce90, 0x150cf50, 0x150e1d0
VTABLE, JUMPS = 0x63fc0b0, 0x465730
CALLBACKS = [(0, 0x150c570, "String"), (24, 0x14fca90, "write_str"),
             (32, 0x14fc980, "write_char"), (40, 0x150bab0, "write_fmt")]
NEW = {ROTATE: None, DATE: None, HOUR: "rust-core", FMT: "vendored-crates",
       0x150c540: "rust-core", 0x150c570: "rust-core", 0x14fc980: "rust-alloc",
       0x150bab0: "rust-core", 0x155c700: "rust-alloc", 0x156d7f0: "vendored-crates"}
GOT = {
    0x64e0f58: (0x1567ad0, "calendar_hour"), 0x64e0b68: (DATE, "liner_date..Day"),
    0x64e0b70: (HOUR, "liner_date..Hour"), 0x64df6e8: (0x141e3a0, "format_inner"),
    0x64df4a0: (0x635de30, "_rjem_sdallocx"), 0x64df620: (0x1680cbf, "panic_bounds_check"),
    0x64df658: (0x16828c0, "to_lower"), 0x64df6f0: (0x1680500, "fmt5write"),
    0x64df720: (0x167fa70, "Formatter3pad"), 0x64df848: (0x1681e40, "sub_overflow"),
    0x64dfa00: (0x167e9d0, "pad_integral"), 0x64e0270: (0x1688a20, "impmNt"),
    0x64e02e0: (0x1688c00, "implNt"), 0x64e0bc8: (0x1689590, "impxNt"),
    0x64e0bb8: (0x1621f30, "StrftimeItems"), 0x64e0bc0: (0x162ab10, "IsoWeek"),
    0x64df700: (0x1689750, "Debug3fmt"), 0x64e1158: (0x1628bc0, "NaiveDate"),
    0x64e1160: (0x162a760, "NaiveTime"),
}
DIRECT = {0x15ebba0: "Display", FMT: "DelayedFormat", 0x1500960: "Display",
          0x14cac50: "do_reserve_and_handle", 0x14ccb40: "OffsetFormat",
          0x150c540: "chrono..format..Item"}
LABELS = {0x63fc3a0: 7, 0x63fc5f0: 7, 0x63fc410: 12, 0x63fc518: 12}
TEMPLATES = {0x43aa84: b'\xc0\x01/\xc0\0', 0x43ab07: b'\xc0\x08/hourly/\xc0\x01/\xc0\0',
             0x43b857: b'\xc0\0', 0x465bc9: b'%Y%m%d'}


def units(folder):
    result = {}
    for path in sorted(folder.glob("*.rcgu.o")):
        if not path.name.startswith(("htprobe.htprobe.", "htprobe.chrono-", "htprobe.core-",
                                     "htprobe.alloc-", "htprobe.std-", "caller.caller.")):
            continue
        obj = Build(path.read_bytes())
        for name, section, _ in obj.symbols:
            if section and name in obj.functions:
                result[name] = obj, section
    return result


def resolve(funcs, fragment, offset=None):
    name, = [n for n in funcs if fragment in n and "drop_in_place" not in n]
    if offset is None:
        return name
    obj, sec = funcs[name]
    (label, section, _), = [r for p, _, _, r in obj.operands(sec) if p == offset]
    return symbol(obj, label, section)


def link(image, site, opcode, dest):
    prefix = bytes.fromhex(opcode)
    raw = prefix + struct.pack("<i", dest-site-len(prefix)-4)
    require(read_at(image, site, len(raw)) == raw, f"link {site:#x}")


def context(image):
    rel = image.relative()
    for slot, dest in [(0x64e0f80, ROTATE), (0x64e0fb0, 0x1560ab0), (0x64e10a0, 0x1570bf0),
                       (0x64e11d8, 0x1564620), (0x64e0978, 0x1501360), (0x64e0998, 0x156d7f0),
                       (0x64e0950, 0x1500d20), (0x64e0a28, 0x1502b80)]:
        require(rel[slot] == dest, "caller slot")
    for site, opcode, dest in [
            (0x15488a3, "ff15", 0x64e0f80), (0x1546799, "488d35", 0x448b77),
            (0x15467ba, "488d35", 0x466d9c), (0x15467d1, "ff15", 0x64e0fb0),
            (0x15461e3, "ff15", 0x64e0950), (0x1546243, "ff15", 0x64e0a28),
            (0x1502c0e, "ff15", 0x64e0a38), (0x1560b34, "488d35", 0x440f12),
            (0x1560b5a, "e8", 0x153a130), (0x1560b80, "ff15", 0x64e11d8),
            (0x1560bab, "488d35", 0x439955), (0x1560c2d, "e8", 0x153a130),
            (0x1570c60, "e8", 0x153aa70), (0x1564639, "ff15", 0x64e0978),
            (0x1564644, "488d05", 0x155c700), (0x15646d1, "e8", 0x15709f0),
            (0x15646e8, "e8", 0x15709f0), (0x1501420, "488b05", 0x64e0998),
            (0x1501442, "488d35", 0x439955)]:
        link(image, site, opcode, dest)
    require(cal["imported_data_symbol"](image, 0x64e0a38) == "unlink", "empty file cleanup")
    for addr, raw in [(0x448b77, b'\xc0\x06/data/\xc0\0'), (0x466d9c, b'daily_liner'),
                      (0x440f12, b'\xc0\x02::\xc0\0'), (0x439955, b'\xc0\x01_\xc0\0'),
                      (0x15646d6, bytes.fromhex("c6442407ff")),
                      (0x15015b1, bytes.fromhex("bf5f000000")),
                      (0x15015c5, bytes.fromhex("4180f820"))]:
        require(read_at(image, addr, len(raw)) == raw, f"registration data {addr:#x}")


def names(image, obj, sec, address, exports):
    count = LABELS[address]
    require(len(obj.data[sec]) == count*16, "label array")
    result = []
    for j, (off, kind, add, (label, part, val)) in zip(range(count), obj.operands(sec), strict=True):
        require((off, kind) == (16*j, 1), "label pointer")
        owner = obj
        if not part:
            owner, part, val = exports[label]
        length, = struct.unpack_from("<Q", obj.data[sec], off+8)
        text = owner.data[part][val+add:val+add+length]
        va = image.relative()[address+off]
        require(read_at(image, address+off+8, 8) == struct.pack("<Q", length)
                and len(text) == length and text == read_at(image, va, length), "calendar label")
        result.append([va, text.decode()])
    return result


def compare_table(image, obj, sec, roots):
    data = obj.data[sec]
    require(len(data) == 48 and data[8:24] == read_at(image, VTABLE+8, 16)
            == struct.pack("<QQ", 24, 8), "String layout")
    for (off, code, key), (pos, k, add, (name, section, value)) in zip(
            CALLBACKS, obj.operands(sec), strict=True):
        label = symbol(obj, name, section)
        require((pos, k, add, value) == (off, 1, 0, 0) and key in label
                and image.relative()[VTABLE+off] == code, "String callback")
        require(roots.setdefault(code, label) == label, "String method disagreement")


EXPECTED_VALIDATION_TXT_EXACT = ['0x1546570 349 raw of 387 bytes, 10 relocations', '0x150ce90 163 raw of 189 bytes, 7 relocations', '0x150cf50 127 raw of 139 bytes, 3 relocations', '0x150e1d0 13557 raw of 14641 bytes, 271 relocations', '0x150c540 31 raw of 35 bytes, 1 relocations', '0x150c570 17 raw of 21 bytes, 1 relocations', '0x14fc980 266 raw of 270 bytes, 1 relocations', '0x150bab0 11 raw of 19 bytes, 2 relocations', '0x155c700 16 raw of 20 bytes, 1 relocations', '0x156d7f0 64 raw of 72 bytes, 2 relocations', '20 supporting bodies rechecked, no additional credit', 'Rejected 0x1546570 mutation (body).', 'Rejected 0x465bc9 mutation (literal).', 'Rejected 0x43ab08 mutation (literal).', 'Rejected 0x466d9c mutation (registration data).', 'Rejected 0x1560b81 mutation (link).', 'Rejected 0x63fc0b8 mutation (String layout).', 'Rejected 0x63fc0d0 mutation (String callback).', 'Rejected 0x64e0b68 mutation (GOT method).', 'Rejected 0x465f72 mutation (calendar label).', 'Rejected 0x465838 mutation (jump table offset).', 'Rejected 0x46ea12 mutation (literal).', '0x1546570 349 raw of 387 bytes, 10 relocations', '0x150ce90 163 raw of 189 bytes, 7 relocations', '0x150cf50 127 raw of 139 bytes, 3 relocations', '0x150e1d0 13557 raw of 14641 bytes, 271 relocations', '0x150c540 31 raw of 35 bytes, 1 relocations', '0x150c570 17 raw of 21 bytes, 1 relocations', '0x14fc980 266 raw of 270 bytes, 1 relocations', '0x150bab0 11 raw of 19 bytes, 2 relocations', '0x155c700 16 raw of 20 bytes, 1 relocations', '0x156d7f0 64 raw of 72 bytes, 2 relocations', '20 supporting bodies rechecked, no additional credit', 'Rejected 0x1546570 mutation (body).', 'Rejected 0x465bc9 mutation (literal).', 'Rejected 0x43ab08 mutation (literal).', 'Rejected 0x466d9c mutation (registration data).', 'Rejected 0x1560b81 mutation (link).', 'Rejected 0x63fc0b8 mutation (String layout).', 'Rejected 0x63fc0d0 mutation (String callback).', 'Rejected 0x64e0b68 mutation (GOT method).', 'Rejected 0x465f72 mutation (calendar label).', 'Rejected 0x465838 mutation (jump table offset).', 'Rejected 0x46ea12 mutation (literal).', '     Running tests/daily_liner.rs (work/foundation-wave20-integrated/test-liner/debug/deps/daily_liner-7d4066bf76a19848)', '', 'running 3 tests', 'test registrations_release_only_the_key_they_own ... ok', 'test generated_suffix_hashes_the_quoted_name ... ok', 'test rotates_in_both_directions_and_removes_only_empty_daily_files ... ok', '', 'test result: ok. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.61s']

def validation_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_TXT_EXACT else 'validation.txt'


def verify(image, funcs):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if validation_txt_exact_mismatch(open(_exact_dir / 'validation.txt').read().splitlines()):
        raise AssertionError('validation.txt exact mismatch')
    context(image)
    exports = cal["source_data"](funcs)
    roots = {ROTATE: resolve(funcs, "caller11daily_liner10DailyLiner8rotation"),
             DATE: resolve(funcs, "liner_date..Day$"), HOUR: resolve(funcs, "liner_date..Hour$"),
             0x155c700: resolve(funcs, "11name_suffix17h", 108),
             0x156d7f0: resolve(funcs, "14generated_name17h", 24)}
    require("6String" in roots[0x155c700] and "Debug" in roots[0x155c700]
            and "NaiveDateTime" in roots[0x156d7f0], "registration formatters")
    checks, records, data, code = {}, [], {}, bytearray()
    for addr, label in [(0x15ebba0, resolve(funcs, "htprobe11daily_liner10DailyLiner8rotation", 96)),
                        (0x15709f0, resolve(funcs, "11name_suffix17h", 167))]:
        child, _ = cal["body_record"](image, addr, label, funcs)
        require(child["comparison"]["relocation_qualified"], "supporting helper")
        checks[addr] = child
    alt, _ = cal["body_record"](image, 0x15ebba0,
                                resolve(funcs, "caller11daily_liner10DailyLiner8rotation", 97), funcs)
    require(not alt["comparison"]["relocation_qualified"], "changed separate-crate formatter")
    for start in NEW:
        name = roots[start]
        row, body = cal["body_record"](image, start, name, funcs)
        require(row["comparison"] and row["comparison"]["relocation_qualified"], f"body {start:#x}")
        obj, section = funcs[name]
        edges = []
        for pos, kind, add, (label, sec, val) in obj.operands(section):
            dest = cal["disp"](image, start+pos)
            edge = dict(offset=pos, kind=kind, addend=add, destination=dest)
            edges.append(edge)
            owner = obj
            if not sec and label in exports:
                owner, sec, val = exports[label]
            sym = symbol(obj, label, sec)
            if kind == 2 and sec.startswith(".rodata"):
                offset = val+add+4
                if list(owner.operands(sec)):
                    require(dest-offset == JUMPS and start == FMT, "jump base")
                    if "jumps" not in data:
                        data["jumps"] = cal["jump_table"](image, JUMPS, owner, sec, FMT, name)
                    edge["subtable"] = offset
                else:
                    # AM/PM comparisons use addresses past the two-byte constants.
                    base = dest - (add + 4)
                    literal = owner.data[sec][val:]
                    if sec.startswith(".rodata.cst"):
                        literal = literal[:int(sec.split(".cst")[1])]
                    elif base in TEMPLATES:
                        require(literal.startswith(TEMPLATES[base]), "format string")
                        literal = TEMPLATES[base]
                    require(literal and literal == read_at(image, base, len(literal)), f"literal {dest:#x}")
                    data[hex(base)] = literal.hex()
                continue
            require(add == -4 and kind in (2, 4, 9), "reference")
            if kind == 2 and sec.startswith(".data.rel.ro"):
                require(val == 0, "data offset")
                if dest == VTABLE:
                    compare_table(image, owner, sec, roots)
                elif dest in LABELS:
                    data[hex(dest)] = names(image, owner, sec, dest, exports)
                else:
                    loc = cal["location"](image, dest, owner, sec, 0, exports)
                    require(loc["target"] == loc["source"], "Chrono location")
                    data[hex(dest)] = loc["target"]
                continue
            edge["symbol"] = bucket["symbol_label"](sym)
            if kind == 9 and dest == 0x64df508:
                require(cal["imported_data_symbol"](image, dest) == sym == "memcpy", "copy")
                continue
            if kind == 9:
                addr, fragment = GOT[dest]
                require(image.relative()[dest] == addr and fragment in sym, "GOT method")
                edge["resolved"] = addr
            elif dest == 0x63f0a50:
                require(kind == 4 and bucket["plt_import"](image, dest) == sym == "_Unwind_Resume", "unwind")
                continue
            else:
                addr = dest
                require(DIRECT[addr] in sym, "local call")
            if addr in NEW and kind != 9:
                require(roots.setdefault(addr, sym) == sym, "root agreement")
            elif addr not in NEW and sym in funcs and addr not in checks:
                child, _ = cal["body_record"](image, addr, sym, funcs)
                require(child["comparison"] and child["comparison"]["relocation_qualified"], hex(addr))
                checks[addr] = child
        require(len(edges) == len(row["relocations"]), "missing field")
        row.update(dependency=NEW[start], bindings=edges, source_offset=len(code))
        records.append(row)
        code.extend(body)
    require(all(hex(a) in data for a in (*LABELS, *TEMPLATES))
            and len(data["jumps"]["signed_offsets"]) == 67, "calendar tables")
    return dict(target_sha256=SHA256, records=records, data=data, callbacks=CALLBACKS,
                rechecked=list(checks.values()), unmatched=[alt]), code


def controls(image, funcs):
    for addr, expected in [(ROTATE, "body"), (0x465bc9, "literal"), (0x43ab08, "literal"),
                           (0x466d9c, "registration data"), (0x1560b81, "link"),
                           (0x63fc0b8, "String layout"), (0x63fc0d0, "String callback"),
                           (0x64e0b68, "GOT method"), (0x465f72, "calendar label"),
                           (JUMPS+264, "jump table offset"), (0x46ea12, "literal")]:
        changed = copy(image)
        if addr in image.relative():
            changed.relative_map = image.relative().copy()
            changed.relative_map[addr] = 0
        else:
            changed.blob = bytearray(image.blob)
            changed.blob[image.offset(addr)] ^= 1
        try:
            verify(changed, funcs)
        except ValueError as exc:
            require(expected in str(exc), str(exc))
        else:
            raise ValueError(f"accepted mutation at {addr:#x}")
        print(f"Rejected {addr:#x} mutation ({expected}).")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("objects", type=Path)
    parser.add_argument("--save", action="store_true")
    parser.add_argument("--controls", action="store_true")
    args = parser.parse_args()
    image = load_image()
    funcs = units(args.objects)
    report, body = verify(image, funcs)
    for row in report["records"]:
        print(hex(row["start"]), row["comparison"]["raw_equal_bytes"], "raw of",
              row["source_size"], "bytes,", len(row["bindings"]), "relocations")
    print(len(report["rechecked"]), "supporting bodies rechecked, no additional credit")
    if args.controls:
        controls(image, funcs)
    for filename, content in [("records.json", json.dumps(report, indent=2)+"\n"),
                              ("rebuilt.hex", body.hex()+"\n")]:
        path = HERE / filename
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text() == content, f"changed {filename}")
