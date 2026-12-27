"""RE-001 #3906. Recheck tmp_path, including its configuration operands and cleanup."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OLD = HERE.parent / "RE-009-node115-tmp-path"
sys.path[:0] = [str(HERE), str(ROOT / "tools")]

from abci_greeting_115 import eh_frame_records, parse_lsda, sections
from byte_progress import compare, digest, require
from trace_path import CONFIG, STATE, FORCE, SITE, START, END, WRITER, SLOTS, PREFIX, exercise
from x86_115 import SHA256, load_image

daily = runpy.run_path(str(HERE.parent / "RE-001-node115-foundation-daily-liner/open/verify.py"))
Build, read, destination = (daily[k] for k in ("Build", "read", "destination"))
fields = daily["prior"]["fields"]
DIFF = [568, 571, 572, 577, 582, 585, 616, 619, 767, 772]
TEXT = {39: b"tmp", 149: b"\xc0\x01/\xc0\x01/\xc0\x00", 416: b"\x05/tmp/\xc0\x00"}
# Byte offset, ELF kind, expected reference, identifying part of the compiler symbol.
EDGES = [
    (39, 2, 0x465A0E, ".rodata."),
    (66, 9, 0x64E0918, "16global_constants13static_config13STATIC_CONFIG"),
    (94, 2, 0x14FCB40, "6String"),
    (119, 2, 0x15EBBA0, "$RF$T$u20$as$u20$core..fmt..Display"),
    (149, 2, 0x440E47, ".Lanon."),
    (165, 9, 0x64DF6E8, "12format_inner"),
    (251, 9, 0x64E0938, "9next_back"),
    (273, 9, 0x64E09B0, "10Components7as_path"),
    (292, 9, 0x64DFCA8, "9from_utf8"),
    (331, 9, 0x64E0928, "6is_dir"),
    (369, 9, 0x64E0940, "10DirBuilder7__create"),
    (391, 4, 0x1500B90, "11ensure_dirs28_"),
    (416, 2, 0x438859, ".Lanon."),
    (437, 9, 0x64DF6E8, "12format_inner"),
    (510, 9, 0x64E0938, "9next_back"),
    (532, 9, 0x64E09B0, "10Components7as_path"),
    (551, 9, 0x64DFCA8, "9from_utf8"),
    (590, 9, 0x64E0928, "6is_dir"),
    (624, 9, 0x64E0940, "10DirBuilder7__create"),
    (642, 4, 0x1500B90, "11ensure_dirs28_"),
    (669, 9, 0x64DF4A0, "_rjem_sdallocx"),
    (761, 9, 0x64DF4A0, "_rjem_sdallocx"),
    (804, 2, FORCE, ".data.rel.ro."),
    (811, 2, SITE, ".data.rel.ro."),
    (827, 9, 0x64DF9F0, "4Once4call"),
    (859, 9, 0x64DF4A0, "_rjem_sdallocx"),
    (877, 9, 0x64DF4C0, "16panic_in_cleanup"),
    (903, 9, 0x64DF4A0, "_rjem_sdallocx"),
    (911, 4, 0x63F0A50, "_Unwind_Resume"),
]
METHODS = {24: 0x150BE10, 32: 0x15005D0}
DESTS = {
    0x14FCB40: [0x64DF720], 0x15EBBA0: [0x64DF720],
    0x15020F0: [0x64E0938, 0x64E09B0, 0x64DFCA8, 0x64E0928, 0x64E0940, 0x1500B90],
    **{addr: [0x63FC098, 0x64DF830, 0x64DFFD0] for addr in METHODS.values()},
}
NEGATIVES = {0x1500A60: (221, 291), 0x1500B90: (108, 115)}


def function(directory, label):
    copies = []
    for path in sorted(directory.glob("pt.base.*.rcgu.o")):
        obj = Build(path.read_bytes())
        copies.extend((obj, name) for name in obj.functions if label in name)
    (obj, name), = copies
    return obj, name


def helper(obj, section, addr):
    return dict(address=addr, source=obj.data[section].hex(), relocations=fields(obj, section))


def extract(im, root):
    folder = root/"cham_dir"
    obj, name = function(folder, "2fu8tmp_path17h")
    direct, check = function(folder, "2fu11ensure_dirs17h")
    helpers = [helper(direct, ".text."+check, 0x15020F0)]
    raw, masks = obj.functions[name]
    require(raw == obj.data[".text."+name], "entire symbol")
    entry = ".gcc_except_table."+name
    require(not list(obj.operands(entry)), "LSDA relocations")
    result = dict(target_sha256=SHA256, symbol=name, sha256=digest(raw), relocations=masks,
                  lsda=obj.data[entry].hex(), symbols=[], helpers=helpers, controls={})
    for operand, edge in zip(obj.operands(".text."+name), EDGES, strict=True):
        off, kind, add, (symbol, section, value) = operand
        pos, expected, va, part = edge
        require((off, kind, add) == (pos, expected, -4) and part in symbol, f"operand {off}")
        result["symbols"].append(symbol)
        if off in TEXT:
            literal = TEXT[off]
            require(obj.data[section][value:value+len(literal)] == literal, "format bytes")
        if off in (94, 119, 331, 391):
            owner = obj
            if not section:
                owner, = [b for b in (Build(p.read_bytes()) for p in folder.glob("pt.*.rcgu.o"))
                          if symbol in b.functions]
                section = ".text."+symbol
            require(value == 0, "helper start")
            helpers.append(helper(owner, section, SLOTS.get(va, va)))
        if va == SITE:
            result["site"] = daily["location"](im, obj, section, va)
        if va == FORCE:
            require(value == 0, "force table offset")
            result["vtable"] = obj.data[section].hex()
            for (idx, typ, delta, (_, sec, at)), (i, method) in zip(
                    obj.operands(section), METHODS.items(), strict=True):
                require((idx, typ, delta, at) == (i, 1, 0, 0), "force method")
                helpers.append(helper(obj, sec, method))
                _, _, _, (_, loc, _) = next(obj.operands(sec))
                site = daily["location"](im, obj, loc, 0x63FC098)
                require(result.setdefault("unwrap_site", site) == site, "shared Once Location")
    for field in ("home_dir", "code_dir"):
        control, label = function(root/field, "2fu8tmp_path17h")
        code, rels = control.functions[label]
        result["controls"][field] = dict(source=code.hex(), relocations=rels)
    return result


def check_body(raw, target, rels, symbols):
    require(len(raw) == len(target) == END-START, "extent")
    for mask, label, (pos, kind, va, part) in zip(rels, symbols, EDGES, strict=True):
        require(mask == dict(offset=pos, kind=kind, addend=-4) and part in label, "field")
        require(raw[pos:pos+4] == bytes(4) and destination(START, target, mask) == va,
                f"unplaced field or target at {pos}")
    result = compare(raw, target, rels)
    require(result["non_relocation_difference_offsets"] == DIFF and
            result["raw_equal_bytes"] == 790 and not result["relocation_qualified"], "retained mismatch")
    return result


def context(im, facts):
    refs = {**SLOTS, CONFIG: 0x17785F0, 0x64DF720: 0x167FA70,
            0x64DF830: 0x1680C10, 0x64DFFD0: 0x5C9D1A0,
            **{FORCE+off: addr for off, addr in METHODS.items()}}
    rows = [(slot, typ, add) for slot, typ, add, _ in im.relocations() if slot in refs]
    require(sorted(rows) == sorted((s, 8, va) for s, va in refs.items()), "RELATIVE bindings")
    require(im.exact_fde(START) == (START, END) and im.exact_fde(WRITER)[1] == 0x15026D1, "FDEs")
    require(read(im, STATE, 4) == struct.pack("<I", 3), "initial state")
    require(bytes.fromhex(facts["vtable"]) == read(im, FORCE, 40) == struct.pack("<5Q", 0, 8, 8, 0, 0),
            "force table")
    for key, addr, col in (("site", SITE, 20), ("unwrap_site", 0x63FC098, 49)):
        site = facts[key]
        path = site["path"].encode()
        require(path == read(im, im.relative()[addr], len(path)) and
                (site["address"], site["line"], site["column"]) == (addr, 219, col) and
                bytes.fromhex(site["descriptor"]) == read(im, addr, 24) ==
                struct.pack("<QQII", 0, len(path), 219, col) and
                im.location(addr, im.relative()) == ("library/std/src/sync/once.rs", 219, col),
                "Once Location")
    for off, _, addr, _ in EDGES:
        if off in TEXT:
            require(read(im, addr, len(TEXT[off])) == TEXT[off], "literal")
    require(read(im, 0x44B7F0, 31) == b"\x1c"+PREFIX+b"\xc0\x00", "writer prefix")
    daily["prior"]["unwind_resume"](im, 0x63F0A50)


def check_helpers(im, items):
    require(sorted(h["address"] for h in items) == sorted([*DESTS, *NEGATIVES]), "helper set")
    for h in items:
        va, raw, rels = h["address"], bytes.fromhex(h["source"]), h["relocations"]
        end = im.exact_fde(va)[1]
        if va in NEGATIVES:
            require((len(raw), end-va) == NEGATIVES[va], "helper counterexample")
            continue
        original = read(im, va, end-va)
        require(compare(raw, original, rels)["relocation_qualified"], f"helper {va:#x}")
        require([destination(va, original, r) for r in rels] == DESTS[va], "helper destinations")


EXPECTED_OFFLINE_LOG_EXACT = ['Input commit 0673df0e815577c57fdb572571b0f913cae7db60 with staged changes', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'Python 3.14.10', '13a152acd97372b191357df23d3eae9f9fce6e1db2965e4cd74b501f2ea841b6  src/node115-base/src/fu.rs', '870cb5035f925d8f27348cd24fe627276077e168afaa7dc244afedcb83cf4a72  tests/test_foundation_tmp_path_115.py', '5a00cde4f46a60df0796448cd468ff1b2a988dd4c770de6465cc64a1ce477c39  research/work-items/RE-009-node115-tmp-path/rebuilt.bin', 'Original RE-009 --verify', 'tmp_path 0x1502f90..0x1503323: 915 B, raw equal 790, masked 116, equal outside relocations False, relocations bound 26/29', '  UNBOUND +0x42 _ZN4base13static_config13STATIC_CONFIG17hd0133a2fc08e79adE -> 0x64e0918 unbound: no registered window expected for this symbol', '  UNBOUND +0x324 .data.rel.ro..Lanon.ec3ee04b4b7dff8f0a66be5f75a85b11.0 -> 0x63fc070 unbound: no registered window expected for this symbol', '  UNBOUND +0x32b .data.rel.ro..Lanon.ec3ee04b4b7dff8f0a66be5f75a85b11.2 -> 0x63fc008 unbound: no registered window expected for this symbol', 'ensure_dirs (control, already registered) 0x15020f0..0x15021c2: 210 B, raw equal 186, masked 24, equal outside relocations True, relocations bound 6/6', 'match.json reproduces: True', 'tmp_path same length as target: True, bytes differing outside relocations: 10', 'RE-001 --build (also reproduced in archive-only mode)', '{', '  "sha256": "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",', '  "cases": 57,', '  "steps_per_body": 7932,', '  "helper_instructions": 215,', '  "writer_instructions": 48,', '  "raw_equal": 790,', '  "fixed_equal": 789,', '  "relocations": 29,', '  "qualified": false,', '  "fixed_differences": [', '    568,', '    571,', '    572,', '    577,', '    582,', '    585,', '    616,', '    619,', '    767,', '    772', '  ],', '  "lsda": 1531176,', '  "regions": [', '    [', '      0,', '      239,', '      null,', '      0', '    ],', '    [', '      239,', '      395,', '      881,', '      0', '    ],', '    [', '      413,', '      441,', '      836,', '      0', '    ],', '    [', '      498,', '      654,', '      841,', '      0', '    ],', '    [', '      681,', '      742,', '      881,', '      0', '    ],', '    [', '      742,', '      871,', '      null,', '      0', '    ],', '    [', '      871,', '      873,', '      875,', '      1', '    ],', '    [', '      873,', '      915,', '      null,', '      0', '    ]', '  ]', '}', 'Focused Python tests (ResourceWarning lines and local paths omitted)', 'test_both_method_bodies (test_foundation_tmp_path_115.TmpPathTests.test_both_method_bodies) ... ok', 'test_comparison_and_cleanup (test_foundation_tmp_path_115.TmpPathTests.test_comparison_and_cleanup) ... ok', 'test_force_site_and_cleanup_changes (test_foundation_tmp_path_115.TmpPathTests.test_force_site_and_cleanup_changes) ... ok', 'test_operand_changes_and_extra_masks (test_foundation_tmp_path_115.TmpPathTests.test_operand_changes_and_extra_masks) ... ok', 'test_records (test_tmp_path_115.TmpPath.test_records) ... [warning omitted]', 'test_verify (test_tmp_path_115.TmpPath.test_verify) ... ok', 'test_window_label (test_tmp_path_115.TmpPath.test_window_label) ... [warning omitted]', 'Ran 7 tests in 16.855s', 'OK', 'cargo test --offline --locked, selected lines', 'test fu::tests::marker_preserves_directory_spelling_and_discards_the_error ... ok', 'test fu::tests::successful_attempt_is_made_once ... ok', 'test fu::tests::staging_keeps_the_first_error_until_after_the_retry ... ok', 'test result: ok. 81 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 1.06s', 'Rust test result lines 60 passed 276 failed 0']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def verify(im, facts):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    context(im, facts)
    check_helpers(im, facts["helpers"])
    old = json.loads((OLD/"match.json").read_bytes())
    previous = old["records"][0]
    raw = (OLD/"rebuilt.bin").read_bytes()[:END-START]
    target = read(im, START, END-START)
    require(SHA256 == facts["target_sha256"] == old["target_sha256"] and
            digest(raw) == facts["sha256"] == previous["source_body_sha256"] and
            digest(target) == previous["target_body_sha256"], "input identity")
    result = check_body(raw, target, facts["relocations"], facts["symbols"])
    home, code = (facts["controls"][key] for key in ("home_dir", "code_dir"))
    require(len(bytes.fromhex(home["source"])) == 911, "home_dir control")
    other = bytes.fromhex(code["source"])
    require(code["relocations"] == facts["relocations"] and
            [i for i, (x, y) in enumerate(zip(raw, other, strict=True)) if x != y] == [85]
            and (raw[85], other[85]) == (24, 48), "code_dir control")
    secs = sections(im.blob)
    fde, = [r for r in eh_frame_records(im.blob, secs)[1] if r["start"] == START]
    data = bytes.fromhex(facts["lsda"])
    require(fde["end"] == END and len(data) == 60 and read(im, fde["lsda"], 60) == data, "LSDA")
    sites = parse_lsda(im.blob, secs, fde)
    require(len(sites) == 8, "region count")
    stats = exercise(im, sites, raw, EDGES)
    return dict(sha256=SHA256, **stats, raw_equal=result["raw_equal_bytes"],
                fixed_equal=result["equal_non_relocation_bytes"], relocations=len(EDGES),
                qualified=result["relocation_qualified"], fixed_differences=DIFF,
                lsda=fde["lsda"], regions=daily["regions"](START, sites))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    path = HERE/"objects.json"
    image = load_image()
    if args.build:
        facts = extract(image, args.build)
        if args.write:
            verify(image, facts)
            path.write_text(json.dumps(facts, indent=2)+"\n")
        require(facts == json.loads(path.read_bytes()), "compiled object evidence changed")
    else:
        require(not args.write, "--write requires --build")
        facts = json.loads(path.read_bytes())
    print(json.dumps(verify(image, facts), indent=2))
