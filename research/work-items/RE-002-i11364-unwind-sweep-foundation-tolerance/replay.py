"""RE-001 #3906 / RE-002 #11364. One #115 build from the watcher check through wc output."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct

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
prior = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-read-helpers")/"replay.py"))
lib, shared, uc, require = (prior[k] for k in ("lib", "shared", "uc", "require"))
COUNT, FILE, COMMAND, CHECK = 0x1500E50, 0x1502320, 0x1536720, 0x1563BC0
SIZES = {COUNT: 1083, FILE: 252, COMMAND: 737, CHECK: 336}
MARKERS = {COUNT: "2fu12file_n_lines", FILE: "19read_file_to_string",
           COMMAND: "5Shell6output", CHECK: "11check_lines"}
NEW = {COUNT: 1083, CHECK: 336}


def location(obj, s, p):
    k, j, add = obj.relocations(s)[p]
    require((k, add) == (2, -4), "location field")
    _, _, sec, pos, _ = obj.syms[j]
    _, size, line, column = struct.unpack_from("<QQII", obj.section(sec), pos)
    kind, path_symbol, offset = obj.relocations(sec)[pos]
    require(kind == 1, "path pointer")
    _, _, path_sec, start, _ = obj.syms[path_symbol]
    start += offset
    return [obj.section(path_sec)[start:start+size].decode(), line, column]


def compile_rows(root, units, wanted):
    symbols = {}
    for path in sorted((root/f"arch{units}").glob("app.base.*.rcgu.o")):
        obj = uc.Object(path.read_bytes())
        for names, s, i, n in obj.functions():
            for name in names:
                symbols.setdefault(name, []).append((obj, s, i, n, name, names))
    rows = []
    for a, n in wanted.items():
        hits = [item for name in symbols if MARKERS[a] in name for item in symbols[name] if item[3] == n]
        require(len(hits) == 1, f"unique {a:#x} in build {units}")
        row = lib["record"](a, str(units), hits)
        row["packet"] = HERE.name
        obj, sec, pos, *_ = hits[0]
        if a == CHECK:
            row["locations"] = [location(obj, sec, pos+p) for p in ([44] if n == 329 else [44, 129])]
        if a == COUNT:
            symbol = row["names"][row["relocations"].index([135, 4])]
            helper, = symbols[symbol]
            raw, fields = helper[0].body(*helper[1:4])
            row["join"] = dict(name=symbol, raw=raw.hex(), fields=fields)
        rows.append(row)
    return rows


def rebuild(root):
    return dict(target_sha256=uc.SHA256, rows=compile_rows(root, 4, SIZES),
                controls=compile_rows(root, 3, {CHECK: 329})+compile_rows(root, 5, {FILE: 252}))


def earlier(a):
    if a == COUNT:
        folder = HERE.with_name("RE-009-i3910-storage-dec24-file-line-count")
        doc = json.loads((folder/"records.json").read_bytes())
        require(doc["target"]["sha256"] == uc.SHA256, "count identity")
        row, = doc["records"]
        fields = row["destinations"]
        dest = [int(f["destination"], 16) for f in fields]
    else:
        folder = HERE.with_name("RE-009-node115-abci-line-count-watch")
        doc = json.loads((folder/"compiled.json").read_bytes())
        require(doc["target_sha256"] == uc.SHA256, "watch identity")
        row, = [r for r in doc["records"] if r["start"] == a]
        fields = row["links"]
        dest = [int(f["effective_va"], 16)+r["addend"]+4
                for f, r in zip(fields, row["relocations"], strict=True)]
    require([r["offset"] for r in row["relocations"]] == [f["offset"] for f in fields], "field order")
    require((row["start"], row["end"]) == (a, a+SIZES[a]), "reference extent")
    return row, dest


def place(md, image, row):
    a = row["start"]
    if a == COMMAND:
        return prior["place"](md, image, row)
    raw = bytearray.fromhex(row["body"])
    old, dest = earlier(a)
    require(sha256(raw).hexdigest() == old["source_body_sha256"], "source body")
    for (p, k), add, d, ref in zip(row["relocations"], row["addends"], dest, old["relocations"], strict=True):
        require((p, k, add) == (ref["offset"], ref["kind"], ref["addend"]), "relocation")
        delta = 24 if d == 0x64F01D8 else 0
        require(add == delta-4 and k in (2, 4, 9), "field addend")
        struct.pack_into("<i", raw, p, (d-delta)+add-(a+p))
    require(raw == image.body(a, SIZES[a]) and sha256(raw).hexdigest() == old["target_body_sha256"],
            "placed code")
    require(list(prior["references"](md, bytes(raw), a).items()) ==
            [(p, d) for (p, _), d in zip(row["relocations"], dest, strict=True)], "instruction operands")
    return dict(sha256=sha256(raw).hexdigest(), destinations=list(map(hex, dest)))


def name(row, p):
    return row["names"][next(i for i, (off, _) in enumerate(row["relocations"]) if off == p)]


def context(md, image, rows):
    # Read each call from the caller FDE. The three edges below the watcher
    # can also be followed directly through the unlinked Rust symbols.
    calls = []
    for base, pc, slot, dest in [(0x2C7D950, 0x2C7DA78, 0x64E1218, CHECK),
                                 (CHECK, 0x1563BF0, 0x64E0958, COUNT),
                                 (CHECK, 0x1563C4D, 0x64E09D8, FILE),
                                 (COUNT, 0x1500F1A, 0x64E0960, COMMAND)]:
        require(pc+6 <= base+image.frame(base)["range"], "caller extent")
        inst = list(md.disasm(image.body(base, pc+6-base), base))[-1]
        require(inst.address == pc and inst.bytes[:2] == b"\xff\x15" and pc+6+inst.disp == slot and
                image.slots.get(slot) == hex(dest), "call edge")
        if base in rows:
            require(name(rows[base], pc+2-base) == rows[dest]["symbol"], "compiled call")
        calls.append([hex(pc), inst.bytes.hex(), hex(slot), hex(dest)])
    cache = [name(rows[a], p) for a, p in [(CHECK, 20), (CHECK, 243), (CHECK, 265),
                                          (COUNT, 45), (COUNT, 977), (COUNT, 999)]]
    require(len(set(cache)) == 1 and "9ARGUMENTS" in cache[0], "shared argument cache")
    locations = []
    for d in (0x63FE4B0, 0x63FE4C8):
        pos = image._offset(".data.rel.ro", d)
        _, size, line, column = struct.unpack_from("<QQII", image.data, pos)
        path = image._offset(".rodata", int(image.slots[d], 16))
        locations.append([image.data[path:path+size].decode(), line, column])
    require(locations == [["base/src/u.rs", 388, 11], ["base/src/u.rs", 391, 29]], "node locations")
    require(rows[CHECK]["locations"] == [["arch/base/lib.rs", 13, 17], ["arch/base/lib.rs", 14, 11]],
            "compiler locations")
    for addr, value in [(0x4388E5, b"\xc0\n.tolerance\0"), (0x4659F2, b"wc-l")]:
        pos = image._offset(".rodata", addr)
        require(image.data[pos:pos+len(value)] == value, "literal")
    ins = {x.address: x for x in md.disasm(image.body(CHECK, SIZES[CHECK]), CHECK)}
    for pc, mn, arg in [(0x1563BF6, "cmp", "rax, 1"), (0x1563BFA, "jne", "0x1563c09"),
                        (0x1563C02, "call", "qword ptr [rax]"), (0x1563C04, "jmp", "0x1563ca6"),
                        (0x1563C79, "call", "0x150caf0")]:
        require((ins[pc].mnemonic, ins[pc].op_str) == (mn, arg), "check branch")
    return dict(calls=calls, node_locations=locations, compiler_locations=rows[CHECK]["locations"],
                cache=cache[0], branch=[f"{pc:#x} {ins[pc].bytes.hex()} {ins[pc].mnemonic} {ins[pc].op_str}"
                                       for pc in ins if 0x1563BF6 <= pc <= 0x1563C04])


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target")
    shared["check"](doc["rows"], image, SIZES)
    rows = {r["start"]: r for r in doc["rows"]}
    for a, row in rows.items():
        require(row["model"] == "4" and row["packet"] == HERE.name and
                MARKERS[a] in row["symbol"], "body identity")
        require(row["fde_bytes"] == 16+len(bytes.fromhex(row["frame"]["cfa"])), "FDE size")
    md = lib["decoder"]()
    report = context(md, image, rows)
    report["placed"] = {hex(a): place(md, image, r) for a, r in rows.items()}
    join = rows[COUNT]["join"]
    require(join["name"] == name(rows[COUNT], 135) and "6Quoter4join" in join["name"], "join call")
    size = len(bytes.fromhex(join["raw"]))
    target_size = image.frame(0x15B0450)["range"]
    require((size, target_size) == (923, 469), "join control")
    report["join"] = dict(start="0x15b0450", object_bytes=size, target_bytes=target_size)
    require([r["start"] for r in doc["controls"]] == [CHECK, FILE], "control set")
    short, padded = doc["controls"]
    for ctrl, units, expected in [(short, "3", ["range", "cfa", "lsda"]), (padded, "5", ["cfa"])]:
        frame = shared["decode"](ctrl["frame"])
        linked = image.frame(ctrl["start"])
        require(ctrl["model"] == units and ctrl["packet"] == HERE.name and
                shared["ledger"].frame_digest(frame) == ctrl["record"] and
                len(bytes.fromhex(ctrl["body"])) == frame["range"], "control frame")
        require(uc.differences(frame, linked) == expected, "control difference")
    require(padded["frame"]["cfa"] == rows[FILE]["frame"]["cfa"]+"00000000" and
            padded["body"] == rows[FILE]["body"], "padded reader")
    require(len(bytes.fromhex(short["body"])) == 329 and short["locations"] == rows[CHECK]["locations"][:1]
            and [129, 2] not in short["relocations"] and [136, 9] in short["relocations"]
            and name(short, 136) == rows[FILE]["symbol"], "short check")
    report["control_differences"] = {str(r["model"]): uc.differences(
        shared["decode"](r["frame"]), image.frame(r["start"])) for r in doc["controls"]}
    return shared["check"]([rows[a] for a in NEW], image, NEW), report


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    require(not args.write or args.objects, "writing requires compiler output")
    doc = rebuild(args.objects) if args.objects else json.loads((HERE/"records.json").read_bytes())
    ledger, report = compare(doc, uc.load_target())
    for file, data in [("records.json", json.dumps(doc, indent=2)+"\n"),
                       ("placements.json", json.dumps(report, indent=2)+"\n"), ("results.tsv", ledger)]:
        if args.write:
            (HERE/file).write_text(data)
        require((HERE/file).read_text() == data, file)
    print(uc.SHA256, "compiled objects" if args.objects else "saved records")
    print(ledger.rstrip())
    print("Joint build", sum(SIZES.values()), "bytes,",
          sum(len(r["relocations"]) for r in doc["rows"]), "operands, four equal unwind records")
    print("Control differences", report["control_differences"])
    print("Location differences", report["node_locations"], report["compiler_locations"])
    print("Join mismatch", report["join"])


if __name__ == "__main__":
    main()
