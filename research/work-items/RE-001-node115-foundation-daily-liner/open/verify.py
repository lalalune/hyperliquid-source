"""RE-001 #3906. Compare the #115 DailyLiner constructor and its exception paths."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
PACKETS = HERE.parents[1]
ROOT = HERE.parents[3]
sys.path[:0] = [str(ROOT / "tools"), str(HERE)]
from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from byte_progress import compare, digest, require
from paired import paired, regions
from trace_open import START, END, CONFIG, STATE, exercise
from x86_115 import SHA256, load_image

Build = runpy.run_path(str(PACKETS / "RE-001-node115-foundation-map-call-bindings/verify.py"))["Build"]
prior = runpy.run_path(str(PACKETS / "RE-001-node115-foundation-message-init/critical/verify.py"))
read, destination = prior["read"], prior["destination"]

# Occurrence, ELF kind, destination in #115 and identifying compiler symbol fragment.
EDGES = [
    (50, 9, 0x64E0990, "3Utc3now"),
    (91, 9, 0x64E0918, "13static_config13STATIC_CONFIG"),
    (119, 2, 0x15433A0, "6stringNtB5_6String"),
    (144, 2, 0x15EBBA0, "fmt..Display"),
    (156, 2, 0x448B77, ".Lanon."),
    (172, 9, 0x64DF6E8, "12format_inner"),
    (189, 2, 0x466D9C, ".Lanon."),
    (211, 9, 0x64E0FB0, "7backend5retry"),
    (232, 9, 0x64DF4A0, "_rjem_sdallocx"),
    (303, 9, 0x64E0B68, "liner_date..Day"),
    (315, 2, 0x43AA84, ".Lanon."),
    (331, 9, 0x64DF6E8, "12format_inner"),
    (347, 9, 0x64E0020, "RecordWriter4open"),
    (422, 9, 0x64DF498, "12handle_error"),
    (435, 9, 0x64DF480, "_rjem_malloc"),
    (462, 9, 0x64DF508, "memcpy"),
    (481, 9, 0x64E0990, "3Utc3now"),
    (666, 2, 0x15EBBA0, "fmt..Display"),
    (678, 2, 0x43B857, ".Lanon."),
    (685, 2, 0x63FDC08, ".data.rel.ro."),
    (696, 9, 0x64DF6B8, "9panic_fmt"),
    (722, 2, 0x63FDBB0, ".data.rel.ro."),
    (729, 2, 0x63FDAD0, ".data.rel.ro."),
    (745, 9, 0x64DF9F0, "4Once4call"),
    (782, 9, 0x64DF4A0, "_rjem_sdallocx"),
    (808, 9, 0x64DF4A0, "_rjem_sdallocx"),
    (816, 4, 0x63F0A50, "_Unwind_Resume"),
    (843, 4, 0x154F2A0, "RecordWriter"),
    (856, 4, 0x154F5B0, "backend..Registration"),
    (864, 4, 0x63F0A50, "_Unwind_Resume"),
    (870, 9, 0x64DF4C0, "16panic_in_cleanup"),
]
SLOTS = {
    0x64E0990: 0x1629690, 0x64E0918: CONFIG, 0x64DF6E8: 0x141E3A0,
    0x64E0FB0: 0x1560AB0, 0x64DF4A0: 0x635DE30, 0x64E0B68: 0x150CE90,
    0x64E0020: 0x14C3B30, 0x64DF498: 0x141E264, 0x64DF480: 0x6355830,
    0x64DF6B8: 0x1680E80, 0x64DF9F0: 0x5C87D50, 0x64DF4C0: 0x1680CAB,
    0x64DF720: 0x167FA70, 0x64DF830: 0x1680C10, 0x64DFFD0: 0x5C9D1A0,
    0x64E10A0: 0x1570BF0, 0x64E0F98: START, CONFIG: 0x17785F0,
}
HELPERS = {
    0x15433A0: [0x64DF720],
    0x15EBBA0: [0x64DF720],
    0x154D040: [0x63FDBD8, 0x64DF830, 0x64DFFD0],
    0x1543DD0: [0x63FDBD8, 0x64DF830, 0x64DFFD0],
    0x154F5B0: [0x64E10A0, 0x64DF4A0, 0x64DF4A0, 0x63F0A50],
}
TEXT = {156: b"\xc0\x06/data/\xc0\x00", 189: b"daily_liner",
        315: b"\xc0\x01/\xc0\x00", 678: b"\xc0\x00"}
REGIONS = [[0,186,None,0], [186,215,788,0], [312,351,820,0], [417,426,825,0],
           [426,474,None,0], [474,485,764,0], [485,837,None,0], [837,860,868,1],
           [860,874,None,0]]


def code_check(raw, target, masks):
    require(len(raw) == len(target) == END-START and len(masks) == len(EDGES), "extent")
    for field, (pos, kind, addr, _) in zip(masks, EDGES, strict=True):
        require(field == dict(offset=pos, kind=kind, addend=-4), "relocation field")
        require(raw[pos:pos+4] == bytes(4), "unplaced bytes")
        require(destination(START, target, field) == addr, f"destination at {pos}")
    result = compare(raw, target, masks)
    require(result["relocation_qualified"] and result["raw_equal_bytes"] == 756, "body")
    return result


def location(im, obj, section, va):
    desc = obj.data[section]
    require(desc == read(im, va, 24), "Location fields")
    zero, size, line, column = struct.unpack("<QQII", desc)
    (off, k, add, (_, sec, value)), = obj.operands(section)
    path = obj.data[sec][value+add:value+add+size]
    require((zero, off, k) == (0, 0, 1) and
            path == read(im, im.relative()[va], size), "Location path")
    if va == 0x63FDC08:
        require((path, line, column) == (b"base/src/daily_liner.rs", 27, 13)
                and (HERE/"driver.rs").read_text().splitlines()[line-1][column-1:]
                == 'panic!("{name}");', "panic site")
    return dict(address=va, descriptor=desc.hex(), path=path.decode(), line=line, column=column)


def helper(im, obj, section, va):
    raw = obj.data[section]
    end = im.exact_fde(va)[1]
    target = read(im, va, end-va)
    masks = prior["fields"](obj, section)
    result = dict(start=va, end=end, section=section, source=raw.hex(), target=target.hex(),
                  relocations=masks, symbols=[s[0] for *_, s in obj.operands(section)])
    if va == 0x154F2A0:
        require((len(raw), len(target)) == (133, 132) and "Liner6writer" in result["symbols"][0]
                and raw[7:9] == b"\xff\x15" and target[7] == 0xE8, "writer mismatch")
        require(va+12+struct.unpack_from("<i", target, 8)[0] == 0x14C3950, "writer call")
        result["comparison"] = "unequal extent"
        return result
    result["comparison"] = compare(raw, target, masks)
    result["destinations"] = [destination(va, target, r) for r in masks]
    require(result["comparison"]["relocation_qualified"] and result["destinations"] == HELPERS[va],
            f"helper at {va:#x}")
    if va in (0x154D040, 0x1543DD0):
        _, _, _, (_, sec, _) = next(obj.operands(section))
        result["location"] = location(im, obj, sec, 0x63FDBD8)
    return result


def extract(directory):
    objects = [Build(p.read_bytes()) for p in sorted(directory.glob("daily.daily.*.rcgu.o"))]
    (obj, name), = [(o, n) for o in objects for n in o.functions if "10open_daily" in n]
    raw, masks = obj.functions[name]
    require(obj.data[".text."+name] == raw, "whole compiler section")
    return objects, obj, name, raw, masks


def check_build(im, directory, fde):
    objects, obj, name, raw, masks = extract(directory)
    target = read(im, START, END-START)
    comparison = code_check(raw, target, masks)
    lst = list(obj.operands(".text."+name))
    result = dict(target_sha256=SHA256, start=START, end=END, symbol=name, relocations=masks,
                  target_body_sha256=digest(target), source_body_sha256=digest(raw),
                  source_offset=0, comparison=comparison, bindings=[], helpers=[])
    for (p, kind, add, (sym, section, value)), (index, k, va, role) in zip(lst, EDGES, strict=True):
        require((p, kind, add) == (index, k, -4) and role in sym, f"symbol at {p}")
        entry = dict(offset=p, symbol=sym, destination=va)
        if kind == 9:
            entry["resolved"] = "memcpy" if p == 462 else SLOTS[va]
        elif p in TEXT:
            text = TEXT[p]
            require(obj.data[section][value:value+len(text)] == text == read(im, va, len(text)),
                    f"text at {p}")
            entry["bytes"] = text.hex()
        elif p in (119, 843, 856):
            result["helpers"].append(helper(im, obj, section, va))
        elif p == 144:
            owner, = [other for other in objects if sym in other.functions]
            result["helpers"].append(helper(im, owner, ".text."+sym, va))
        elif p in (685, 729):
            entry["location"] = location(im, obj, section, va)
        elif p == 722:
            desc = obj.data[section]
            require(desc == read(im, va, 40) == struct.pack("<5Q", 0, 8, 8, 0, 0), "Once table")
            entry["bytes"] = desc.hex()
            for (off, typ, delta, (_, sec, at)), (i, fn) in zip(
                    obj.operands(section), [(24, 0x154D040), (32, 0x1543DD0)], strict=True):
                require((off, typ, delta, at) == (i, 1, 0, 0) and
                        im.relative()[va+i] == fn, "Once method")
                result["helpers"].append(helper(im, obj, sec, fn))
        result["bindings"].append(entry)
    require(lst[3][3] == lst[17][3], "borrowed formatter")
    key = ".gcc_except_table."+name
    lsda = obj.data[key]
    require(not list(obj.operands(key)) and lsda == read(im, fde["lsda"], 64), "LSDA bytes")
    result["lsda"] = dict(address=fde["lsda"], bytes=lsda.hex(), regions=REGIONS)
    return result, raw

def context(im):
    caller = 0x1545DCB
    require(im.exact_fde(START) == (START, END) and im.fde(caller)[0] == 0x1545D20, "FDEs")
    insn = read(im, caller, 6)
    require(insn[:2] == b"\xff\x15" and caller+6+struct.unpack_from("<i", insn, 2)[0] ==
            0x64E0F98, "incoming constructor call")
    require(read(im, STATE, 4) == b"\x03\x00\x00\x00", "initial Once state")
    slots = []
    for va, expected in SLOTS.items():
        require(im.relative()[va] == expected, f"RELATIVE {va:#x}")
        slots.append(dict(slot=va, address=expected,
                          end=None if expected == CONFIG else im.exact_fde(expected)[1]))
    (kind, addend, idx), = [(k, a, i) for s, k, a, i in im.relocations() if s == 0x64DF508]
    symbol = im.named[".dynsym"]["address"] + 24*idx
    off = struct.unpack("<I", read(im, symbol, 4))[0]
    require((kind, addend) == (6, 0) and read(im, im.named[".dynstr"]["address"]+off, 7)
            == b"memcpy\0", "memcpy import")
    return dict(caller=caller, bytes=insn.hex(), relative=slots, memcpy_index=idx,
                resume_slot=prior["unwind_resume"](im, 0x63F0A50))


def controls(raw, target, masks):
    masked = {i for r in masks for i in range(r["offset"], r["offset"]+4)}
    bad = bytearray(target)
    for i in range(len(target)):
        bad[i] ^= 1
        valid = compare(raw, bad, masks)["relocation_qualified"]
        require(valid == (i in masked), f"mask at {i}")
        if valid:
            try:
                code_check(raw, bad, masks)
            except ValueError as exc:
                require(str(exc).startswith("destination at "), "unexpected rejection")
            else:
                raise AssertionError(f"accepted redirected field at {i}")
        bad[i] ^= 1
    return dict(rejected_fixed=len(raw)-len(masked), rejected_operand=len(masked))


def check_archive(im, doc, raw, fde):
    target = read(im, START, END-START)
    require(doc["target_sha256"] == SHA256 and doc["target_body_sha256"] == digest(target)
            and doc["source_body_sha256"] == digest(raw), "archived digests")
    masks = doc["relocations"]
    require(code_check(raw, target, masks) == doc["comparison"], "comparison replay")
    require(doc["lsda"]["bytes"] == read(im, fde["lsda"], 64).hex(), "unwind replay")
    for h in doc["helpers"]:
        va, end = h["start"], h["end"]
        original = read(im, va, end-va)
        require(original.hex() == h["target"] and im.exact_fde(va)[1] == end, "helper extent")
        rebuilt = bytes.fromhex(h["source"])
        if va == 0x154F2A0:
            require(len(rebuilt) == 133 and len(original) == 132, "retained counterexample")
        else:
            require(compare(rebuilt, original, h["relocations"]) == h["comparison"]
                    and h["comparison"]["relocation_qualified"], "helper replay")
            require([destination(va, original, r) for r in h["relocations"]] ==
                    h["destinations"] == HELPERS[va], "helper targets")
    for binding, (p, _, addr, symbol) in zip(doc["bindings"], EDGES, strict=True):
        require(binding["offset"] == p and binding["destination"] == addr
                and symbol in binding["symbol"], f"binding {p}")
    return controls(raw, target, masks)


EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #3906 node115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', "0x1546700..0x1546a6a {'bytes': 874, 'raw_equal_bytes': 756, 'relocation_bytes': 124, 'non_relocation_bytes': 750, 'equal_non_relocation_bytes': 750, 'raw_equal': False, 'relocation_qualified': True}", '31 bindings, 64 LSDA bytes, nine regions, cold Once table and two callbacks', '0x15433a0 20 20 qualified', '0x15ebba0 19 19 qualified', '0x154d040 102 102 qualified', '0x1543dd0 102 102 qualified', '0x154f2a0 133 132 unequal extent', '0x154f5b0 79 79 qualified', 'unregistered home_dir control 870 vs 874', "corruption {'rejected_fixed': 750, 'rejected_operand': 124}", 'cases 26 instructions 2344 distinct 174', 'paired release FDEs 32 regions 133']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--builds", type=Path, nargs=3, metavar=("A", "B", "CONTROL"))
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.builds is not None, "provide builds when exporting")
    im = load_image()
    secs = sections(im.blob)
    fdes = {f["start"]: f for f in eh_frame_records(im.blob, secs)[1]}
    fde = fdes[START]
    sites = parse_lsda(im.blob, secs, fde)
    require(fde["end"] == END and fde["lsda"] == 0x1795F8
            and regions(START, sites) == REGIONS, "constructor regions")
    records, archive = HERE/"records.json", HERE/"body.bin"
    if args.builds:
        a, b, control = args.builds
        doc, raw = check_build(im, a, fde)
        require((doc, raw) == check_build(im, b, fde), "two fresh builds")
        _, _, _, wrong, fields = extract(control)
        require(len(wrong) == 870 and len(fields) == 31, "home_dir control")
        doc["home_dir_control"] = dict(source=wrong.hex(), relocations=fields,
                                       comparison="unequal extent")
    else:
        doc, raw = json.loads(records.read_bytes()), archive.read_bytes()
    doc["control_counts"] = check_archive(im, doc, raw, fde)
    doc["context"] = context(im)
    doc["behavior"] = exercise(im, sites)
    doc["paired"] = paired(im, secs, fdes)
    for path, data in [(records, (json.dumps(doc, indent=2)+"\n").encode()), (archive, raw)]:
        if args.write:
            path.write_bytes(data)
        else:
            require(path.read_bytes() == data, str(path.relative_to(ROOT)))
    print("RE-001 #3906 node115", SHA256)
    print("0x1546700..0x1546a6a", {k: v for k, v in doc["comparison"].items() if not isinstance(v, list)})
    print("31 bindings, 64 LSDA bytes, nine regions, cold Once table and two callbacks")
    for h in doc["helpers"]:
        print(hex(h["start"]), len(h["source"])//2, h["end"]-h["start"],
              "qualified" if isinstance(h["comparison"], dict) else h["comparison"])
    print("unregistered home_dir control", len(doc["home_dir_control"]["source"])//2, "vs", len(raw))
    print("corruption", doc["control_counts"])
    trace = doc["behavior"]
    print("cases", len(trace["cases"]), "instructions", trace["instructions"], "distinct", trace["distinct"])
    frames = doc["paired"]
    print("paired release FDEs", len(frames), "regions", sum(len(f["sites"]) for f in frames))


if __name__ == "__main__":
    main()
