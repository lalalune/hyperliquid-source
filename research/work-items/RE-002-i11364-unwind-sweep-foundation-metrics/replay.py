"""RE-001 #3906 and RE-002 #11364. Node #115 metric writers in one ThinLTO build."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import struct

import capstone as cs
from elftools.elf.elffile import ELFFile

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
# Writer -> direct caller, call site, serializer, type suggested by that serializer.
WRITERS = {0x14C3370: (0x1547530, 0x15489BB, 0x1548F40, "Stats"),
           0x14C34F0: (0x1547530, 0x1547D71, 0x15492C0, "Sample"),
           0x14C3670: (0x1545900, 0x1545C5B, 0x1545EB0, "Delta")}
WRITE, PANIC, DROP = 0x14C37F0, 0x14C3AC0, 0x14C4D00
GROW, RESERVE, DISPLAY = 0x14CAB60, 0x14CAC50, 0x1500960
RESUME, TEMPLATE, LOCATION = 0x63F0A50, 0x4304A5, 0x63F8E10
SIZES = {**dict.fromkeys(WRITERS, 373), WRITE: 171, PANIC: 103, DROP: 209, GROW: 233, RESERVE: 142, DISPLAY: 23}
TAGS = {**dict.fromkeys(WRITERS, "records5frame"), WRITE: "RecordWriter12write_record",
        PANIC: "Liner6writer28_", DROP: "drop_in_place$LT$std..io..error..Error",
        GROW: "11finish_grow", RESERVE: "do_reserve_and_handle", DISPLAY: "Display$GT$3fmt"}
GOT = {**BASE["SLOTS"], 0x64E0008: (0x154CE40, "FlushGate4tick"), 0x64E0010: (0x1533D60, "write_all_cold"),
       0x64DF4B0: (0x5CA84B0, "Display3fmt"), 0x64DF6B8: (0x1680E80, "panic_fmt"),
       0x64DF580: (0x635A790, "_rjem_rallocx"), 0x64DF590: (0x63577F0, "_rjem_mallocx"),
       0x64DF720: (0x167FA70, "Formatter3pad")}
# These direct and indirect callees differ in size. No helper credit for them.
GAPS = {0x1548F40: (711, 883), 0x15492C0: (409, 516), 0x1545EB0: (275, 326),
        0x14C3950: (498, 354), 0x1533E80: (325, 346), 0x154CE40: (236, 416), 0x1533D60: (693, 277)}
GAPS.update({0x6355830: (170, 194), 0x635DE30: (154, 165), 0x635A790: (7, 11),
             0x635A7A0: (4813, 7975), 0x63577F0: (5914, 12182)})
PATTERN = bytes.fromhex("c0023a20c000")


def canonical(name):
    # ThinLTO promotion names include a directory-dependent decimal suffix.
    return re.sub(r"\.llvm\.\d+$", "", name)


def extract(objects, a, size):
    matches = []
    for obj in objects:
        for names, sec, off, n in obj.functions():
            if len(names) != 1 or n != size or TAGS[a] not in names[0]:
                continue
            raw, spans = obj.body(sec, off, n)
            fields = [(p-off, kind, obj.symbol(j), add) for p, (kind, j, add) in
                      sorted(obj.relocations(sec).items()) if off <= p < off+n]
            if a in WRITERS and not any("metrics.."+WRITERS[a][3]+"$GT$9serialize" in s for _, _, s, _ in fields):
                continue
            require(spans == tuple((p, 4) for p, *_ in fields), "object field widths")
            frame = obj.frame(sec, off)
            segment, start, end, *_ = obj._sites[sec, off]
            matches.append(dict(start=a, packet=HERE.name, symbol=names[0], body=raw.hex(),
                                relocations=[[p, k] for p, k, _, _ in fields],
                                names=[s for _, _, s, _ in fields], addends=[v for *_, v in fields],
                                fde=[start, end, len(obj.section(segment))],
                                frame={k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k]
                                       for k in uc.FIELDS}, record=shared["ledger"].frame_digest(frame)))
    require(len(matches) == 1, f"{a:#x} expected one compiler symbol, got {len(matches)}")
    return matches[0]


def link(rows, elf):
    """Check actual linker destinations before replacing any operand with a node VA."""
    symbols = {s.name: (s["st_value"], s["st_size"]) for s in elf.get_section_by_name(".symtab").iter_symbols()}
    dyn = elf.get_section_by_name(".dynsym")
    reloc = {r["r_offset"]: (r["r_info_type"], dyn.get_symbol(r["r_info_sym"]).name, r["r_addend"])
             for section in (".rela.dyn", ".rela.plt")
             for r in elf.get_section_by_name(section).iter_relocations()}

    def read(name, va, n):
        section = elf.get_section_by_name(name)
        p = va - section["sh_addr"]
        require(0 <= p <= section["sh_size"]-n, "linked section")
        return section.data()[p:p+n]

    for row in rows:
        va, n = symbols[row["symbol"]]
        raw = bytes.fromhex(row["body"])
        code = read(".text", va, n)
        require(n == len(raw) and uc.same_code(raw, [(p, 4) for p, _ in row["relocations"]], code),
                "local linker changed fixed code")
        sizes, destinations = [], []
        for (p, k), sym in zip(row["relocations"], row["names"], strict=True):
            dest = va+p+4+struct.unpack_from("<i", code, p)[0]
            destinations.append(dest)
            if sym == "_Unwind_Resume":
                stub = read(".plt", dest, 6)
                slot = dest+6+struct.unpack_from("<i", stub, 2)[0]
                require(stub[:2] == b"\xff\x25" and reloc[slot] == (7, sym, 0), "local unwind import")
            elif sym == "memcpy":
                require(reloc[dest] == (6, sym, 0), "local memcpy import")
            elif row["start"] == PANIC and p == 52:
                require(read(".rodata", dest, len(PATTERN)) == PATTERN, "local format")
            elif row["start"] == PANIC and p == 59:
                _, length, line, col = struct.unpack("<QQII", read(".data.rel.ro", dest, 24))
                kind, _, path = reloc[dest]
                require(kind == 8, "local location relocation")
                row["location"] = [read(".rodata", path, length).decode(), line, col]
            else:
                if k == 9:
                    kind, _, dest = reloc[dest]
                    require(kind == 8, "local GOT resolution")
                start, size = symbols[sym]
                require(dest == start and size > 0, "local symbol binding")
                sizes.append(size)
                continue
            sizes.append(None)
        row["linked_sizes"] = sizes
        row["linked_refs"] = destinations
        row["linked_body"] = code.hex()
        row["linked_start"] = va
        row["symbol"] = canonical(row["symbol"])
        row["names"] = list(map(canonical, row["names"]))


def rebuild(root):
    def objects(limit):
        return [uc.Object(p.read_bytes()) for p in sorted((root/str(limit)).glob("base.base.*.rcgu.o"))]

    objects55 = objects(55)
    rows = [extract(objects55, a, n) for a, n in SIZES.items()]
    with (root/"55/base").open("rb") as f:
        link(rows, ELFFile(f))
    objects60 = objects(60)
    control = extract(objects60, WRITE, 387)
    for row in rows[:3]:
        alt = extract(objects60, row["start"], 373)
        require(alt["body"] == row["body"] and alt["frame"] == row["frame"] and
                list(map(canonical, alt["names"])) == row["names"], "control writer")
    with (root/"60/base").open("rb") as f:
        link([control], ELFFile(f))
    return dict(target_sha256=uc.SHA256, rows=rows, control=control)


def target_context(image, rows, md):
    with shared["INVENTORY"].open() as f:
        inventory = {int(row["start"], 16): row for row in csv.DictReader(f, delimiter="\t")}
    for a, n in SIZES.items():
        require(int(inventory[a]["end"], 16) == a+n, "inventory extent")
        expected = "library" if a in (DROP, GROW, RESERVE, DISPLAY) else "foundation"
        require(inventory[a]["decision"] == expected, "inventory owner")
    for a, (caller, pc, _, name) in WRITERS.items():
        raw = image.body(caller, image.frame(caller)["range"])
        sites = [(j, op) for j, _, m, op in md.disasm_lite(raw, caller) if m == "call" and op == hex(a)]
        require(sites == [(pc, hex(a))], "metric caller")
        code = {j-a: (m, op) for j, _, m, op in md.disasm_lite(image.body(a, 373), a)}
        require(code[0xea] == ("mov", "byte ptr [rbx + rax], 0xa") and code[0xfd] == ("call", hex(WRITE)),
                "LF and append")
        require((code[0x11] == ("mov", "rbx, qword ptr [rdx]") if name == "Sample"
                 else code[0xb] == ("mov", "rbx, rdx")), "record indirection")
    BASE["imports"](image)
    pos = image._offset(".rodata", TEMPLATE)
    require(image.data[pos:pos+6] == PATTERN, "format literal")
    pos = image._offset(".data.rel.ro", LOCATION)
    require(struct.unpack_from("<QQII", image.data, pos) == (0, 17, 75, 29), "target panic location")
    pos = image._offset(".rodata", int(image.slots[LOCATION], 16))
    require(image.data[pos:pos+17] == b"base/src/liner.rs", "target source path")
    require(rows[PANIC]["location"] == [f"research/work-items/{HERE.name}/../../../src/node115-base/src/liner.rs",
                                        33, 41], "compiler panic location")


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target digest")
    ledger = shared["check"](doc["rows"], image, SIZES)
    rows = {r["start"]: r for r in doc["rows"]}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    target_context(image, rows, md)
    tags = {0x14C3950: "Liner6writer17h", 0x1533E80: "flush_buf", RESUME: "_Unwind_Resume",
            TEMPLATE: ".Lanon.", LOCATION: "rel.ro..Lanon."}
    tags.update({s: "metrics.."+name+"$GT$9serialize" for _, _, s, name in WRITERS.values()})
    require(Counter(k for row in rows.values() for _, k in row["relocations"]) == {9: 35, 4: 24, 2: 3},
            "field counts")
    placed, mismatches, seen = {}, {}, {}
    for a, row in rows.items():
        require(row["packet"] == HERE.name and TAGS[a] in row["symbol"], "function identity")
        begin, end, limit = row["fde"]
        require(0 <= begin < end <= limit and end-begin == 16+len(bytes.fromhex(row["frame"]["cfa"])),
                "object FDE")
        raw = bytearray.fromhex(row["body"])
        target = image.body(a, len(raw))
        refs = references(md, target, a)
        local = bytes.fromhex(row["linked_body"])
        require(uc.same_code(raw, [(p, 4) for p, _ in row["relocations"]], local), "local linked body")
        va = row["linked_start"]
        local_refs = references(md, local, va)
        require(list(local_refs.values()) == row["linked_refs"], "local references")
        require(list(refs) == list(local_refs) == [p for p, _ in row["relocations"]], "instruction fields")
        for (p, k), name, add, size in zip(row["relocations"], row["names"], row["addends"],
                                           row["linked_sizes"], strict=True):
            d = refs[p]
            require(add == -4, "signed addend")
            if k == 9:
                callee, tag = GOT[d]
                require(tag in name and (callee is None or image.slots.get(d) == hex(callee)), "GOT target")
            else:
                require(k == (2 if d in (TEMPLATE, LOCATION, DISPLAY) else 4), "relative field kind")
                callee = None if d in (TEMPLATE, LOCATION, RESUME) else d
                if d in rows:
                    require(name == rows[d]["symbol"] and local_refs[p] == rows[d]["linked_start"],
                            "shared local callee")
                else:
                    require(tags[d] in name, "direct target")
            if callee is None:
                require(size is None, "external or data")
            else:
                require(isinstance(size, int) and size > 0, "local target extent")
                require(seen.setdefault(callee, (name, size)) == (name, size), "inconsistent binding")
                node_size = image.frame(callee)["range"]
                if size != node_size:
                    mismatches[callee] = (size, node_size)
            struct.pack_into("<i", raw, p, d+add-(a+p))
        require(raw == target, "placed body")
        placed[hex(a)] = dict(sha256=sha256(raw).hexdigest(), fields={p: hex(d) for p, d in refs.items()})
    require(mismatches == GAPS, "callee extent gaps")
    control = doc["control"]
    require(control["start"] == WRITE and control["symbol"] == rows[WRITE]["symbol"] and
            len(bytes.fromhex(control["body"])) == control["frame"]["range"] == 387 and
            shared["ledger"].frame_digest(shared["decode"](control["frame"])) == control["record"],
            "control append")
    require(references(md, bytes.fromhex(control["linked_body"]), control["linked_start"]) ==
            dict(zip((p for p, _ in control["relocations"]), control["linked_refs"], strict=True)), "control operands")
    require(all(any(tag in name for name in control["names"]) for tag in ("duration_from_seconds", "checked_add_signed"))
            and not any("FlushGate4tick" in name for name in control["names"]), "control inlining")
    return dict(placed=placed, different_lengths={hex(a): list(pair) for a, pair in sorted(mismatches.items())}), ledger


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing needs compiler objects")
    image = uc.load_target()
    records = HERE/"records.json"
    doc = rebuild(args.objects) if args.objects else json.loads(records.read_bytes())
    summary, ledger = compare(doc, image)
    for path, data in ((records, json.dumps(doc, indent=2)+"\n"),
                       (HERE/"placements.json", json.dumps(summary, indent=2)+"\n"),
                       (HERE/"results.tsv", ledger)):
        if args.write:
            path.write_bytes(data.encode())
        require(path.read_bytes() == data.encode(), path.name)
    print("Linux x86-64 node #115", uc.SHA256)
    print("Recompiled objects and linked probe" if args.objects else "Saved compiler records")
    for a, n in SIZES.items():
        print(hex(a), n, "bytes, unwind equal,", len(summary["placed"][hex(a)]["fields"]), "fields")
    print("9 functions, 2000 placed bytes, 62 operands. 3 new Foundation unwind verdicts.")
    print("Control append 387 vs 171. Mismatched callee lengths", summary["different_lengths"])


if __name__ == "__main__":
    check_manifest()
    main()
