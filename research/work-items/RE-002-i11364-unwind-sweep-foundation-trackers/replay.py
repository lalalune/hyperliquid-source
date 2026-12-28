"""RE-001 #3906 / RE-002 #11364. Typed file trackers on Linux x86-64 node #115."""
import argparse
import csv
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct

import capstone as cs

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

BASE = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-json-maps") / "replay.py"))
shared, uc, require, references = (BASE[k] for k in ("shared", "uc", "require", "references"))
ACK, RULE = 0x1549E20, 0x154A360
# Object group, complete extent, disambiguating compiler symbol fragment.
PLAN = {
    0x1503330: ("wide", 830, "8BTreeMap"), 0x1503670: ("wide", 869, "12BugAlertAcks"),
    0x15039E0: ("wide", 869, "14CritMsgIgnores"), 0x1503D50: ("wide", 862, "6string6String"),
    0x1504330: ("wide", 1127, "12BugAlertAcks"), 0x1504C10: ("wide", 1127, "14CritMsgIgnores"),
    0x1507F10: ("wide", 3047, "10is_ignored"), 0x150CD90: ("wide", 241, "13simd_contains"),
    0x1549950: ("wide", 1224, "17reload_if_changed"),
    ACK: ("wide", 1341, "12BugAlertAcksE7tracked"), RULE: ("wide", 1341, "14CritMsgIgnoresE7tracked"),
    0x154F600: ("wide", 124, "4crit12BugAlertAcks"), 0x154F680: ("wide", 236, "4crit14CritMsgIgnores"),
    0x16E5710: ("named", 1155, "15load_or_default"), 0x1740070: ("named", 857, "14read_from_file"),
    0x2C7F100: ("path", 595, "12firewall_ips"), 0x57D1DC0: ("named", 1087, "15load_or_default"),
    0x57D2200: ("named", 980, "15load_or_default"),
}
SIZES = {a: n for a, (_, n, _) in PLAN.items()}
LIBRARY = {0x150CD90, 0x154F600, 0x154F680}
STRINGS = {0x63FBF70: b"bug_alert_ack", 0x63FBF80: b"crit_msg_ignore", 0x63FC0F8: b"firewall_ips"}
UNWRAP = b"called `Result::unwrap()` on an `Err` value"
LITERALS = {
    0x446B15: b"\x0emissing file: \xc0\0", 0x43B857: b"\xc0\0", 0x4659CB: b"BugAlertAcks",
    0x4659D7: b"CritMsgIgnores", 0x4659E5: b"rmp", 0x4802D5: b"rmp", 0x465863: b"  ",
    0x432625: b"&Error updating FileModTimeTracker for \xc0\x02: \xc0\0",
    0x43EC01: b"\xc0\xc0\x17/file_mod_time_tracker/\xc0\x05.json\0",
    0x43DC01: b"1could not load file, using default value. Error: \xc0\0",
    0x453AA0: struct.pack("<QQ", 1, 0), 0x4536E0: struct.pack("<dd", 5., 5.),
    **dict.fromkeys((0x467008, 0x47D39A, 0x9362C3), UNWRAP),
}
GOT = {
    0x64DF480: (0x6355830, "_rjem_malloc"), 0x64DF498: (0x141E264, "handle_error"),
    0x64DF4A0: (0x635DE30, "_rjem_sdallocx"), 0x64DF4C0: (0x1680CAB, "panic_in_cleanup"),
    0x64DF508: (None, "memcpy"), 0x64DF620: (0x1680CBF, "panic_bounds_check"),
    0x64DF670: (0x16806C0, "slice_error_fail"), 0x64DF6A0: (0x1680C30, "unwrap_failed"),
    0x64DF6E8: (0x141E3A0, "format_inner"), 0x64DF9F0: (0x5C87D50, "Once4call"),
    0x64DF9F8: (None, "bcmp"), 0x64DFC28: (0x1457050, "Display"),
    0x64DFCA8: (0x16815E0, "from_utf8"), 0x64DFCB8: (0x167FF90, "StrSearcher"),
    0x64E0918: (0x64F06C0, "STATIC_CONFIG"), 0x64E0928: (0x1500A60, "is_dir"),
    0x64E0938: (0x5CAB560, "DoubleEndedIterator"), 0x64E0940: (0x5C8F4C0, "DirBuilder"),
    0x64E0948: (0x1500C10, "6expand"), 0x64E0950: (0x1500D20, "is_file"),
    0x64E0990: (0x1629690, "Utc3now"), 0x64E09B0: (0x5C8E8C0, "Components7as_path"),
    0x64E09B8: (0x5CA4D50, "4read5inner"), 0x64E09C0: (0x5CA4940, "read_to_string"),
    0x64E09E8: (0x15024A0, "write_bytes"), 0x64E0A10: (0x15027D0, "modified_time"),
    0x64E0AA0: (0x16290D0, "add_days"), 0x64E0B18: (0x150B310, "6report"),
    0x64E0F70: (0x15ED960, "duration_from_seconds"), 0x64E0F78: (0x162A9A0, "overflowing_add_signed"),
}
CALLS = {0x1503852: 0x15040B0, 0x1503BC2: 0x15040B0,
         0x150C035: RULE, 0x150C046: ACK, 0x150A5CC: 0x1549950, 0x1549B79: 0x15039E0,
         0x154A535: 0x15039E0, 0x154DBA6: 0x1503330, 0x1563458: 0x1503D50,
         0x175CF4B: 0x16E5710, 0x16E58A0: 0x1740070, 0x2AE6F9B: 0x2C7F100, 0x5644E73: 0x57D2200}


def label(name):
    # Only scratch-directory-dependent parts of text labels. Never change object bytes.
    name = re.sub(r"\.llvm\.\d+$", "", name)
    name = re.sub(r"Cs[a-zA-Z0-9]+_4base", "C4base", name)
    return re.sub(r"\.Lanon\.[0-9a-f]{32}\.", ".Lanon.", name)


def literal(group, obj, key, add, dest):
    sec, off = obj.place((2, key, add+4))
    if not sec:
        sym = obj.symbol(key)
        (obj, sec, off), = [(other, s, i) for other in group.values()
                            for j, (_, _, s, i, _) in enumerate(other.syms) if s and other.symbol(j) == sym]
    if dest in STRINGS:
        ptr, length = struct.unpack_from("<QQ", obj.section(sec), off)
        kind, key, offset = obj.relocations(sec)[off]
        require(kind == 1 and ptr == 0 and length == len(STRINGS[dest]), "promoted str relocation")
        sec, off = obj.place((2, key, offset))
    else:
        length = len(LITERALS[dest])
    return obj.section(sec)[off:off+length].hex()


def extract(group, a, model, size, tag, destinations):
    matches = []
    for path, obj in group.items():
        # Multiple CGUs emit drop glue. Use the instance beside both constructors.
        if a in (0x154F600, 0x154F680) and not any(
                PLAN[ACK][2] in names[0] for names, *_ in obj.functions()):
            continue
        for names, sec, off, n in obj.functions():
            if n != size or len(names) != 1 or tag not in names[0]:
                continue
            raw, spans = obj.body(sec, off, n)
            fields = [(p-off, k, j, add) for p, (k, j, add) in sorted(obj.relocations(sec).items())
                      if off <= p < off+n]
            require(spans == tuple((p, 4) for p, *_ in fields), "field widths")
            values = {str(p): literal(group, obj, j, add, destinations[p]) for p, k, j, add in fields
                      if k == 2 and (destinations.get(p) in STRINGS or destinations.get(p) in LITERALS)}
            frame = obj.frame(sec, off)
            segment, start, end, *_ = obj._sites[sec, off]
            matches.append(dict(start=a, packet=HERE.name, model=model, symbol=label(names[0]), body=raw.hex(),
                                relocations=[[p, k] for p, k, *_ in fields], literals=values,
                                names=[label(obj.symbol(j)) for _, _, j, _ in fields],
                                addends=[v for *_, v in fields], fde=[start, end, len(obj.section(segment))],
                                frame={k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k]
                                       for k in uc.FIELDS}, record=shared["ledger"].frame_digest(frame)))
    require(len(matches) == 1, f"{a:#x} expected one candidate, got {len(matches)}")
    return matches[0]


def rebuild(root, image):
    def group(model):
        return {p: uc.Object(p.read_bytes()) for p in sorted((root/model).glob("**/release/deps/tracker_harness-*.rcgu.o"))
                if (".base-" in p.name or ".tracker_harness." in p.name) and p.read_bytes()[:4] == b"\x7fELF"}
    groups = {m: group(m) for m in ("wide", "named", "path", "control")}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    rows = [extract(groups[m], a, m, n, tag, references(md, image.body(a, n), a))
            for a, (m, n, tag) in PLAN.items()]
    controls = [extract(groups["control"], a, "control", 885, PLAN[a][2], {}) for a in (0x1503670, 0x15039E0)]
    return dict(target_sha256=uc.SHA256, rows=rows, controls=controls)


def context(image):
    with shared["INVENTORY"].open() as f:
        owners = {int(r["start"], 16): r for r in csv.DictReader(f, delimiter="\t")}
    for a, n in SIZES.items():
        if a == 0x1740070:  # Auxiliary reader beyond the frozen Foundation list.
            continue
        require(int(owners[a]["end"], 16) == a+n and
                owners[a]["decision"] == ("library" if a in LIBRARY else "foundation"), "inventory")
    for pc, dest in CALLS.items():
        require(image.body(pc, 5) == b"\xe8"+struct.pack("<i", dest-pc-5), "direct caller")
    require(image.body(0x1509F76, 6) == b"\xff\x15"+struct.pack("<i", 0x64E0AF8-0x1509F7C)
            and image.slots[0x64E0AF8] == "0x1507f10", "matcher caller")
    require(BASE["ranges"]["resume"](image) == 0x63F0A50, "unwind stub")
    section = image.secs[".rela.dyn"]
    at = section["offset"]
    syms = list(image._symtab(".dynsym", ".dynstr"))
    external = {d: (info & 0xffffffff, add, syms[info >> 32][0])
                for d, info, add in struct.iter_unpack("<QQq", image.data[at:at+section["size"]])
                if d in GOT and GOT[d][0] is None}
    for slot, (address, role) in GOT.items():
        if address is None:
            require(external[slot] == (6, 0, role), "import binding")
        else:
            require(image.slots[slot] == hex(address), "GOT resolution")
    for va, expected in (STRINGS | LITERALS).items():
        if va in STRINGS:
            at = image._offset(".data.rel.ro", va)
            require(struct.unpack_from("<Q", image.data, at+8)[0] == len(expected), "name length")
            va = int(image.slots[va], 16)
        at = image._offset(".rodata", va)
        require(image.data[at:at+len(expected)] == expected, "target string or literal")


def control_check(md, controls, rows):
    def nops(raw):
        return [(pc, size) for pc, size, m, _ in md.disasm_lite(raw, 0) if m == "nop"]
    require([c["start"] for c in controls] == [0x1503670, 0x15039E0], "control scope")
    for c in controls:
        row = rows[c["start"]]
        require(c["symbol"] == row["symbol"] and c["model"] == "control", "control type")
        code = bytes.fromhex(c["body"])
        require(len(code) == c["frame"]["range"] == 885 and
                shared["ledger"].frame_digest(shared["decode"](c["frame"])) == c["record"], "control extent")
        require(code[17:27] == bytes.fromhex("48894c2420488d442420") and nops(code) == [(310, 10)] and
                nops(bytes.fromhex(row["body"])) == [(300, 4)], "caller spill or loop alignment")


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target digest")
    ledger = shared["check"](doc["rows"], image, SIZES)
    rows = {row["start"]: row for row in doc["rows"]}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    context(image)
    control_check(md, doc["controls"], rows)
    placed = {}
    used, literals = set(), set()
    for a, row in rows.items():
        m, n, tag = PLAN[a]
        require(row["model"] == m and tag in row["symbol"] and row["packet"] == HERE.name, "object role")
        lo, hi, length = row["fde"]
        require(0 <= lo < hi <= length, "source FDE")
        raw = bytearray.fromhex(row["body"])
        target = image.body(a, n)
        refs = references(md, target, a)
        require(sorted(refs) == [p for p, _ in row["relocations"]], "disassembled operands")
        expected = {}
        for (p, k), name, add in zip(row["relocations"], row["names"], row["addends"], strict=True):
            d = refs[p]
            require(add == {0x4679D4: 0, 0x4679D8: 4, 0x64F01D8: 20}.get(d, -4), "ELF addend")
            if d in GOT:
                require(k == 9 and GOT[d][1] in name, "GOT role")
                used.add(d)
            elif d in STRINGS or d in LITERALS:
                require(k == 2, "literal relocation")
                expected[str(p)] = (STRINGS | LITERALS)[d].hex()
                literals.add(d)
            elif d in rows:
                require(k == 4 and name == rows[d]["symbol"], "internal call target")
            elif d == 0x63F0A50:
                require(k == 4 and name == "_Unwind_Resume", "unwind reference")
            else:
                require(k in (2, 4), "unexpected binding")
            struct.pack_into("<i", raw, p, d-(a+p+4))
        require(expected == row["literals"], "compiler literal")
        require(raw == target, "placed bytes")
        placed[hex(a)] = dict(sha256=sha256(raw).hexdigest(), fields={str(p): hex(d) for p, d in refs.items()})
    require(used == GOT.keys() and literals == (STRINGS | LITERALS).keys(), "binding coverage")
    # CLI PR #55780. A false regular-file result jumps into creation. The other
    # arm calls the typed reader and stores its error after the fallback report.
    for a, name, reader, writer in ((ACK, 0x63FBF70, 0x1503670, 0x1504330),
                                     (RULE, 0x63FBF80, 0x15039E0, 0x1504C10)):
        refs = placed[hex(a)]["fields"]
        require([refs[str(p)] for p in (90, 162, 286, 470, 738)] ==
                list(map(hex, (name, 0x64E0950, writer, reader, 0x64E0B18))), "tracker paths")
        insns = {pc-a: (mn, op) for pc, _, mn, op in md.disasm_lite(image.body(a, SIZES[a]), a)}
        require(insns[0xa6] == ("test", "al, al") and insns[0xa8] == ("je", hex(a+0xdc)) and
                insns[0x1ea] == ("jno", hex(a+0x201)) and
                insns[0x332] == ("mov", "qword ptr [rbx + 0x48], rax"), "create and error branches")
    require(rows[ACK]["body"] == rows[RULE]["body"], "unplaced constructors")
    return dict(placed=placed), ledger


def comparable(doc):
    # LLVM may reorder functions within the source .eh_frame section and renumber
    # anonymous data. Preserve the original positions in the archived capture.
    copy = json.loads(json.dumps(doc))
    for row in copy["rows"] + copy["controls"]:
        start, end, size = row["fde"]
        require(0 <= start < end <= size, "invalid FDE extent")
        row["fde"] = end - start
        row["names"] = [re.sub(r"(?:\.L)?anon\.(?:[0-9a-f]{32}\.)?\d+$", "anonymous", name)
                        for name in row["names"]]
    return copy


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing needs compiler objects")
    image = uc.load_target()
    records = HERE/"records.json"
    doc = rebuild(args.objects, image) if args.objects else json.loads(records.read_bytes())
    summary, ledger = compare(doc, image)
    for path, data in ((records, json.dumps(doc, indent=2)+"\n"),
                       (HERE/"placements.json", json.dumps(summary, indent=2)+"\n"),
                       (HERE/"results.tsv", ledger)):
        if args.write:
            path.write_bytes(data.encode())
        if path == records and args.objects and not args.write:
            saved = json.loads(records.read_bytes())
            require(comparable(saved) == comparable(doc), "recompiled evidence")
            require(compare(saved, image) == (summary, ledger), "saved comparison")
        else:
            require(path.read_bytes() == data.encode(), path.name)
    print("Linux x86-64 node #115", uc.SHA256)
    print("Recompiled objects" if args.objects else "Saved compiler records")
    totals = []
    for a, n in SIZES.items():
        count = len(summary["placed"][hex(a)]["fields"])
        totals.append(count)
        print(hex(a), n, "bytes, unwind equal,", count, "fields")
    print(len(SIZES), "functions,", sum(SIZES.values()), "placed bytes,", sum(totals), "operands")
    print("Both reader controls 885 vs 869 bytes. Six new Foundation unwind verdicts.")


if __name__ == "__main__":
    main()
