"""RE-001 #3906 / RE-002 #11364. Static comparison of both node #115 vote-map paths."""
import argparse
from collections import Counter
import csv
from hashlib import sha256
import json
from pathlib import Path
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

base = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-inserts")/"replay.py"))
shared, uc, require = (base[k] for k in ("shared", "uc", "require"))
LEFT, RIGHT = 0x2D9B800, 0x3CC0BB0
INLINE, OUTLINED = 0x2E46010, 0x3D2A730
SUB = 0x46F31B0
ENTRY, SEARCH, ORDER, DROP = 0x3CC87B0, 0x4555D80, 0x452B0A0, 0x393E830
CONTROLS = {ENTRY: "control", DROP: "control", INLINE: "units-control"}
ROLES = {LEFT: "from_unique_rows", RIGHT: "from_unique_rows", INLINE: "OutcomeDeployOperation",
         OUTLINED: "OutcomeDeployOperation", ENTRY: "5entry17", SEARCH: "binary_search_by",
         ORDER: "closure", DROP: "IntoIter", SUB: "SetSubDeployerInput"}
TABLES = {LEFT: (113, 18, 6), RIGHT: (113, 18, 6), INLINE: (13,), OUTLINED: (13,), ORDER: (7, 13)}
SLOTS = {0x64DF4A0: (0x635DE30, "sdallocx"), 0x64DF4C0: (0x1680CAB, "panic_in_cleanup"),
         0x64E8190: (0x37027B0, "driftsort_main"), 0x64DF508: (None, "memcpy"),
         0x64DF9F8: (None, "bcmp"), 0x64DFB50: (None, "memcmp")}


def plan():
    with (HERE/"plan.tsv").open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    result = {}
    for row in rows:
        a = int(row["start"], 16)
        sites = [[int(x, 16) for x in p.split(":")] for p in row["caller_and_site"].split(",")]
        dest = [] if row["destinations"] == "-" else [int(x, 16) for x in row["destinations"].split(",")]
        result[a] = int(row["bytes"]), row["model"], sites, dest
    require(len(rows) == 9 and list(result) == sorted(ROLES), "start set")
    with shared["INVENTORY"].open() as f:
        owned = {int(r["start"], 16): int(r["end"], 16) for r in csv.DictReader(f, delimiter="\t")
                 if r["decision"] == "foundation"}
    require({a for a in result if a in owned} == {LEFT, RIGHT, ENTRY, ORDER}, "inventory scope")
    require(all(owned[a] == a+result[a][0] for a in result if a in owned), "inventory extent")
    return result


def tables(obj, sec, off, fields, counts):
    starts = [obj.place((kind, sym, add+4)) for _, kind, sym, add in fields if kind == 2]
    if not counts:
        require(not starts, "unexpected data")
        return []
    table = starts[0][0]
    raw = obj.section(table)
    rels = obj.relocations(table)
    require(raw == bytes(4*sum(counts)) and set(rels) == set(range(0, len(raw), 4)), "table extents")
    result = []
    pos = 0
    for (idx, begin), count in zip(starts, counts, strict=True):
        require(idx == table and begin == pos, "subtable offset")
        offsets = []
        for i in range(count):
            owner, add = obj.place(rels[pos])
            require(owner == sec, "table owner")
            offsets.append(add-off-4*i)
            pos += 4
        result.append(offsets)
    return result


def extract(root, model, a, n, image):
    if model == "maps":
        pattern = "x86_64-unknown-linux-gnu/release/deps/vote_maps_program-*.vote_maps-*.rcgu.o"
    elif model in ("units", "names", "units-control"):
        pattern = "release/deps/outcome_eq_units-*.outcome_eq_units.*.rcgu.o"
    else:
        pattern = "libentry.entry.*.rcgu.o"
    matches = []
    for path in sorted((root/model).glob(pattern)):
        obj = uc.Object(path.read_bytes())
        for names, sec, off, size in obj.functions():
            if n != size:
                continue
            code, spans = obj.body(sec, off, n)
            if not uc.same_code(code, spans, image.body(a, n)):
                continue
            symbol, = names
            fields = [(p-off, k, j, add) for p, (k, j, add) in sorted(obj.relocations(sec).items())
                      if off <= p < off+n]
            require(spans == tuple((p, 4) for p, *_ in fields), "compiler field widths")
            frame = obj.frame(sec, off)
            section, begin, end, *_ = obj._sites[sec, off]
            matches.append(dict(start=a, packet=HERE.name, model=model, symbol=symbol, body=code.hex(),
                                relocations=[[p, k] for p, k, _, _ in fields],
                                names=[obj.symbol(j) for _, _, j, _ in fields],
                                addends=[v for _, _, _, v in fields],
                                tables=tables(obj, sec, off, fields, TABLES.get(a, ())),
                                fde=[begin, end, len(obj.section(section))],
                                frame={k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k]
                                       for k in uc.FIELDS}, record=shared["ledger"].frame_digest(frame)))
    require(len(matches) == (2 if a == OUTLINED else 1), f"{model} {a:#x}: {len(matches)} matches")
    return matches


def rebuild(root, image):
    rows, controls, alternate = [], [], []
    for a, (size, model, _, _) in plan().items():
        first, *more = extract(root, model, a, size, image)
        rows.append(first)
        alternate.extend(more)
        if a in CONTROLS:
            controls.extend(extract(root, CONTROLS[a], a, size, image))
    return dict(target_sha256=uc.SHA256, rows=rows, controls=controls, alternate=alternate)


def imports(image):
    require(base["ranges"]["resume"](image) == 0x63F0A50, "unwind stub")
    section = image.secs[".rela.dyn"]
    at = section["offset"]
    rels = struct.iter_unpack("<QQq", image.data[at:at+section["size"]])
    syms = list(image._symtab(".dynsym", ".dynstr"))
    external = {target: (info & 0xffffffff, add, syms[info >> 32][0])
                for target, info, add in rels if target in SLOTS and SLOTS[target][0] is None}
    for slot, (address, name) in SLOTS.items():
        if address is None:
            require(external[slot] == (6, 0, name), "dynamic binding")
        else:
            require(image.slots.get(slot) == hex(address), "local binding")


def callers(image, specs, md):
    seen = set()
    for a, (_, _, sites, _) in specs.items():
        require(sites, "missing site")
        for parent, pc in sites:
            require(pc not in seen and parent <= pc <= parent+image.frame(parent)["range"]-5, "caller extent")
            seen.add(pc)
            ins = list(md.disasm_lite(image.body(parent, pc+5-parent), parent))
            op = "jmp" if a == SUB else "call"
            require(ins and ins[-1] == (pc, 5, op, hex(a)), "caller destination")
    require(len(seen) == 21, "site count")


def place(row, spec, image, md):
    a, raw = row["start"], bytearray.fromhex(row["body"])
    n, model, _, dest = spec
    require(len(raw) == n and row["model"] == model and row["packet"] == HERE.name, "model extent")
    role = "lookup" if a == ENTRY and model == "control" else ROLES[a]
    require(role in row["symbol"], "compiler role")
    begin, end, limit = row["fde"]
    require(0 <= begin < end <= limit and end-begin == 16+len(bytes.fromhex(row["frame"]["cfa"])),
            "compiler FDE extent")
    require(tuple(map(len, row["tables"])) == TABLES.get(a, ()), "switch counts")
    ops = list(md.disasm_lite(bytes(raw), 0))
    boundaries = {pc for pc, *_ in ops}
    require(sum(size for _, size, *_ in ops) == n, "instruction coverage")
    tables, base_offset, encoded = iter(row["tables"]), 0, bytearray()
    for (i, kind), sym, add, d in zip(row["relocations"], row["names"], row["addends"], dest, strict=True):
        require(raw[i:i+4] == bytes(4), "nonzero displacement")
        if kind == 2:
            require(add == base_offset-4 and sym.startswith(".rodata."), "table addend")
            offsets = next(tables)
            require(all(x in boundaries for x in offsets), "switch target")
            placed = b"".join(struct.pack("<i", a+x-d) for x in offsets)
            pos = image._offset(".rodata", d)
            require(placed == image.data[pos:pos+len(placed)], "placed jump table")
            encoded.extend(placed)
            base_offset += len(placed)
        elif kind == 4:
            require(add == -4 and raw[i-1] in (0xe8, 0xe9), "branch field")
            require(d == 0x63F0A50 if sym == "_Unwind_Resume" else d in image.fdes, "helper destination")
        else:
            require(kind == 9 and add == -4 and SLOTS[d][1] in sym, "slot binding")
        # The plan records the effective address, including the subtable offset.
        struct.pack_into("<i", raw, i, d-(a+i+4))
    require(next(tables, None) is None, "unused jump table")
    require(raw == image.body(a, n), "placed code")
    refs = base["references"](md, bytes(raw), a)
    require(list(refs.items()) == [(i, d) for (i, _), d in zip(row["relocations"], dest, strict=True)],
            "instruction field boundaries")
    return dict(placed_sha256=sha256(raw).hexdigest(), jump_bytes=encoded.hex())


def pair(image, md, x, y):
    first = image.frame(x)
    require(not uc.differences(first, image.frame(y)), "paired frames")
    n = first["range"]
    a, b = image.body(x, n), image.body(y, n)
    left, right = (base["references"](md, code, pc) for pc, code in ((x, a), (y, b)))
    require(left.keys() == right.keys(), "paired field layout")
    changed = [i for i in range(n) if a[i] != b[i]]
    require(all(any(p <= i < p+4 for p in left) for i in changed), "difference outside references")
    return dict(first=hex(x), second=hex(y), size=n, differences=changed,
                destinations={hex(p): [hex(v), hex(right[p])] for p, v in left.items()})


def family(rows, specs, image, md):
    require(rows[LEFT] == dict(rows[RIGHT], start=LEFT), "constructor specialization")
    copies = []
    groups = []
    for a in (LEFT, RIGHT):
        by_size = {image.frame(p)["range"]: (p, pc-p) for p, pc in specs[a][2]}
        require(sorted(by_size) == [653, 912, 930, 973, 1212], "visitor sizes")
        groups.append(by_size)
    for n, (x, off) in sorted(groups[0].items()):
        y, other = groups[1][n]
        require(off == other, "visitor call position")
        copies.append(pair(image, md, x, y))
    root = pair(image, md, LEFT, RIGHT)
    helpers = {}
    for (i, kind), x, y, sym in zip(rows[LEFT]["relocations"], specs[LEFT][3], specs[RIGHT][3],
                                     rows[LEFT]["names"], strict=True):
        if x == y or kind == 2:
            continue
        require(kind == 4, "different constructor slot")
        if i == 0xF04:
            require((x, y) == (INLINE, OUTLINED) and "OutcomeDeployOperation" in sym, "outcome branch")
            continue
        if (x, y) not in helpers:
            helpers[x, y] = pair(image, md, x, y)
    require(len(helpers) == 24, "constructor helper pairs")
    return dict(visitors=copies, constructors=root, helpers=list(helpers.values()))


def paths(rows, specs, image, md):
    require(rows[SEARCH]["names"] == [rows[ORDER]["symbol"]]*5, "search closure")
    require(specs[SEARCH][3] == [ORDER]*5, "search calls")
    require(rows[ENTRY]["names"][0] == rows[SEARCH]["symbol"], "entry search")
    require(specs[ENTRY][3][5] == DROP and "IntoIter" in rows[ENTRY]["names"][5], "iterator drop")
    for a, offset in ((INLINE, 0x9F), (OUTLINED, 0xA2)):
        require(rows[a]["tables"][0][12] == offset, "sub-deployer arm")
    idx = rows[OUTLINED]["relocations"].index([0xC0, 4])
    require(rows[OUTLINED]["names"][idx] == rows[SUB]["symbol"] and specs[OUTLINED][3][idx] == SUB,
            "outlined comparison")
    require(all("SetSubDeployerInput" not in s for s in rows[INLINE]["names"]), "inline comparison")
    # The element loop advances each input by 22. Check the two scalar bytes and
    # the 16+4 byte comparison as well as the backward edge in both copies.
    loops = []
    for a, start, end in ((INLINE, 0xC4, 0x11B), (SUB, 0x10, 0x59)):
        instructions = list(md.disasm_lite(image.body(a, specs[a][0]), a))
        loop = [(op, operand) for pc, _, op, operand in instructions if start <= pc-a < end]
        require(loop[-1] == ("jne", hex(a+start)), "row loop edge")
        require([text.split(", ")[-1] for op, text in loop if op == "add"] == ["0x16", "0x16"], "stride")
        require([op for op, _ in loop] == [
            "movzx", "cmp", "jne", "movzx", "cmp", "jne", "movdqu", "movdqu", "pcmpeqb",
            "movd", "movd", "pcmpeqb", "pand", "pmovmskb", "cmp", "jne", "add", "add", "dec", "jne"
        ], "row comparison")
        loops.append([f"{op} {operand}" for op, operand in loop])
    return loops


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target digest")
    specs = plan()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    callers(image, specs, md)
    imports(image)
    sizes = {a: v[0] for a, v in specs.items()}
    ledger = shared["check"](doc["rows"], image, sizes)
    rows = {r["start"]: r for r in doc["rows"]}
    counts = Counter(k for row in rows.values() for _, k in row["relocations"])
    require(counts == {2: 10, 4: 125, 9: 128}, "field counts")
    summary = {hex(a): place(row, specs[a], image, md) for a, row in rows.items()}
    other, = doc["alternate"]
    require(other == dict(rows[OUTLINED], fde=other["fde"]) and other["fde"] != rows[OUTLINED]["fde"],
            "second equality instance")
    place(other, specs[OUTLINED], image, md)
    require([r["start"] for r in doc["controls"]] == sorted(CONTROLS), "control set")
    for old in doc["controls"]:
        a = old["start"]
        best = rows[a]
        n, _, sites, dest = specs[a]
        place(old, (n, CONTROLS[a], sites, dest), image, md)
        require(all(old[k] == best[k] for k in ("body", "relocations", "tables", "addends")), "control body")
        require(old["frame"] == dict(best["frame"], cfa=best["frame"]["cfa"]+"00000000"), "control CFA")
        require(old["fde"][1] == old["fde"][2], "control end")
        frame = shared["decode"](old["frame"])
        require(shared["ledger"].frame_digest(frame) == old["record"], "control digest")
    summary["pairs"] = family(rows, specs, image, md)
    summary["comparison_loops"] = paths(rows, specs, image, md)
    return summary, ledger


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
        require(path.read_bytes() == data.encode(), path.name)
    print("Linux x86-64 node #115", uc.SHA256)
    print("Recompiled objects" if args.objects else "Saved records", "match this packet.")
    for row in doc["rows"]:
        print(hex(row["start"]), row["model"], row["frame"]["range"], "bytes, unwind equal,",
              len(row["relocations"]), "fields,", sum(map(len, row["tables"])), "switch entries")
    print("9 complete symbols, 25147 placed bytes, 263 fields, 320 switch entries.")
    print("5 visitor pairs and 24 constructor helper pairs agree outside references.")


if __name__ == "__main__":
    main()
