"""RE-001 #3906 and RE-002 #11364. Check both margin-table dispatchers offline."""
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

previous = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-json-maps")/"replay.py"))
shared, uc, require, references = (previous[k] for k in ("shared", "uc", "require", "references"))
pair = previous["base"]["pair"]
PARENTS = 0x1923C70, 0x496C5E0
MAP = 0x2796500, 0x596F890
SEQ = 0x27CE080, 0x59B7A30
COPIED = 0x2805C20, 0x59AFDD0
BUILD = 0x2DA0CD0, 0x4DBB260
VEC = 0x23289D0, 0x5B4C610
CLEAN = 0x2779620, 0x594BE80
ROW = 0x27773E0, 0x5948670
SHRINK = 0x24D49F0, 0x5804970
SORT = 0x26C7270, 0x53EA2C0
READERS = set(MAP+SEQ+COPIED)
MODELS = {"margin-rmp": {MAP[0], SEQ[0], ROW[0], *CLEAN}, "margin-json": set(COPIED),
          "prealloc": {ROW[1]}, "hinted": {MAP[1], SEQ[1], *VEC, *SHRINK, *SORT}}
CONVERT = 0x64E4CE8


def plan():
    with (HERE/"plan.tsv").open() as f:
        inputs = list(csv.DictReader(f, delimiter="\t"))
    specs = {}
    for row in inputs:
        a = int(row["start"], 16)
        model = row["model"]
        require(a in MODELS[model], "reader model")
        sites = [tuple(int(x, 16) for x in p.split(":")) for p in row["caller_and_site"].split(",")]
        dest = [int(x, 16) for x in row["destinations"].split(",") if x != "-"]
        specs[a] = int(row["bytes"]), model, sites, dest
    require(len(inputs) == 16 and list(specs) == sorted(set.union(*MODELS.values())), "reader set")
    with shared["INVENTORY"].open() as f:
        owned = {int(r["start"], 16): int(r["end"], 16) for r in csv.DictReader(f, delimiter="\t")
                 if r["decision"] == "foundation"}
    require(owned.keys() & specs.keys() == READERS and
            all(owned[a] == a+specs[a][0] for a in READERS), "inventory scope")
    return specs


def rebuild(root, image):
    groups = {}
    rows = []
    for a, (n, model, _, _) in plan().items():
        pattern = "map_rows_bin.map_rows.map_rows.*.rcgu.o"
        if model == "hinted":
            pattern = "release/deps/l1map_margin_rows-*.l1map_margin_rows.*.rcgu.o"
        elif model == "prealloc":
            pattern = "release/deps/p06rows_bin-*.p06rows-*.rcgu.o"
        elif a in CLEAN or a == ROW[0]:
            # Local definitions in the visitor's own compilation unit.
            pattern = "map_rows_bin.map_rows.map_rows.*-cgu.2.rcgu.o.rcgu.o"
        if (model, pattern) not in groups:
            groups[model, pattern] = [uc.Object(p.read_bytes()) for p in sorted((root/model).glob(pattern))]
        row = previous["extract"](groups[model, pattern], model, a, n, image)
        rows.append(dict(row, packet=HERE.name))
    return dict(target_sha256=uc.SHA256, rows=rows)


def calls(image, md, specs):
    seen = set()
    for a, (_, _, sites, _) in specs.items():
        require(sites, "empty callers")
        for caller, pc in sites:
            require(pc not in seen and caller <= pc <= caller+image.frame(caller)["range"]-5, "caller range")
            ins = list(md.disasm_lite(image.body(caller, pc+5-caller), caller))
            require(ins and ins[-1] == (pc, 5, "call", hex(a)), "incoming call")
            seen.add(pc)
    require(len(seen) == 32, "caller count")


def constant(image, addr, values):
    if addr in (0x642E2B8, 0x649CEF8):
        path = b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_core/src/de/value.rs\0"
        data = struct.pack("<QQII", 0, 64, 1096, 17)
        require(values == [data.hex(), path.hex()], "sequence location")
        require(image.slots.get(addr) == "0x4366e1", "sequence pointer")
        start = image._offset(".rodata", 0x4366E1)
        require(image.data[start:start+len(path)] == path, "sequence source")
        sec = ".data.rel.ro"
    else:
        require(addr in (0x616A3F, 0x93EA19, 0x5F7454, 0x9385EC), "literal address")
        data = b"MarginTableId" if addr in (0x616A3F, 0x93EA19) else b"duplicate key"
        require(values == [data.hex()], "reader literal")
        sec = ".rodata"
    start = image._offset(sec, addr)
    require(image.data[start:start+len(data)] == data, "literal bytes")


def place(image, md, spec, row):
    a = row["start"]
    n, model, _, dest = spec
    raw = bytearray.fromhex(row["body"])
    require((len(raw), row["model"], row["packet"]) == (n, model, HERE.name), "compiler extent")
    symbols = [row["symbol"], *row["aliases"]]
    require(len(set(symbols)) == len(symbols) == (2 if a in SORT else 1), "alias count")
    role = ("MapAccess" if a in MAP else "SeqAccess" if a in SEQ else "SeqDeserializer" if a in COPIED else
            "shrink_to" if a in SHRINK else "insertion_sort_shift_left" if a in SORT else
            "Drop4drop" if a in VEC else "drop_in_place")
    key = "7p06rows" if a == ROW[1] else "MarginTableId"
    require(all(role in s and key in s for s in symbols), "compiler role")
    if a in READERS:
        require(("visit_map" if a in MAP else "visit_seq") in row["symbol"], "reader role")
    start, end, limit = row["fde"]
    require(0 <= start < end <= limit and end-start == 16+len(bytes.fromhex(row["frame"]["cfa"])), "FDE size")
    data = iter(row["data"])
    for (p, k), d, sym, add in zip(row["relocations"], dest, row["names"], row["addends"], strict=True):
        require(add == -4 and raw[p:p+4] == bytes(4), "unplaced field")
        if k == 2:
            require("anon." in sym, "literal symbol")
            constant(image, d, next(data))
        elif k == 4:
            require(raw[p-1] in (0xE8, 0xE9), "transfer opcode")
            require(d == 0x63F0A50 if sym == "_Unwind_Resume" else d in image.fdes, "helper boundary")
        else:
            require(k == 9, "relocation kind")
            if d == CONVERT:
                require(a in MAP and ("4into" if a == MAP[0] else "take_table") in sym, "table conversion")
            else:
                require(previous["SLOTS"][d][1] in sym, "slot role")
        struct.pack_into("<i", raw, p, d+add-(a+p))
    require(next(data, None) is None and raw == image.body(a, n), "placed body")
    refs = references(md, bytes(raw), a)
    require(list(refs.items()) == [(i, d) for (i, _), d in zip(row["relocations"], dest, strict=True)],
            "field locations")
    return sha256(raw).hexdigest()


def cleanup(image, md, a):
    """Decode both layouts of the branch on the map field at row offset 32."""
    raw = image.body(a, 75)
    ops = {pc-a: (op, args) for pc, _, op, args in md.disasm_lite(raw, a)}
    tree, ring, empty, second = (0x25, 0x34, 0x49, 0x32) if a == ROW[0] else (0x29, 0x36, 0x27, 0x25)
    expected = {4: ("mov", "rsi, qword ptr [rdi + 8]"), 8: ("test", "rsi, rsi"),
                0xB: ("je", hex(a+0x19)), 0xD: ("mov", "rdi, qword ptr [rbx + 0x10]"),
                0x19: ("mov", "rax, qword ptr [rbx + 0x20]"), 0x1D: ("mov", "rcx, rax"),
                0x20: ("neg", "rcx"), tree: ("add", "rbx, 0x28"), tree+4: ("mov", "rdi, rbx"),
                ring: ("mov", "rdi, qword ptr [rbx + 0x28]"), ring+4: ("shl", "rax, 3"),
                ring+8: ("lea", "rsi, [rax + rax*4]"), empty+1: ("ret", "")}
    require(all(ops[k] == v for k, v in expected.items()), "row layout")
    refs = references(md, raw, a)
    require(refs == {0x15: 0x64DF4A0, tree+9: (0x247D140 if a == ROW[0] else 0x5248380),
                     ring+17: 0x64DF4A0}, "cleanup transfers")
    # NEG sets OF only for the signed minimum and CF for every nonzero operand.
    paths = {}
    for tag, expected_exit in ((0, empty), (1, ring), (64, ring), (1 << 63, tree)):
        overflow, carry = tag == 1 << 63, tag != 0
        pc = 0x23
        for _ in range(2):
            op, text = ops[pc]
            take = {"jo": overflow, "jno": not overflow, "jb": carry, "jae": not carry}[op]
            pc = int(text, 16)-a if take else pc+2
            if pc != second:
                break
        require(pc == expected_exit, "cleanup branch")
        paths[hex(tag)] = hex(pc)
    return paths


def paths(image, md, specs, rows):
    previous["imports"](image)
    require(image.slots.get(CONVERT) == "0x3896d80", "conversion destination")
    dispatch = pair(image, md, *PARENTS)
    require(dispatch["size"] == 2073, "dispatcher extent")
    for offset, children in ((0x136, MAP), (0x1E4, SEQ), (0x4F9, COPIED)):
        require(dispatch["destinations"][hex(offset)] == list(map(hex, children)), "dispatch edge")
    for i in range(2):
        for a in (MAP[i], SEQ[i], COPIED[i]):
            dest = specs[a][3]
            require([d for d in dest if d in (0x64E6698, *BUILD, *VEC, *ROW, *CLEAN)] ==
                    [0x64E6698, BUILD[i], VEC[i], ROW[i], CLEAN[i]], "reader helper order")
            require((CONVERT in dest) == (a in MAP), "conversion path")
            if a in MAP+SEQ:
                require(rows[a]["names"][dest.index(VEC[i] if i else CLEAN[i])] ==
                        rows[VEC[i] if i else CLEAN[i]]["symbol"], "local cleanup symbol")
                if not i:
                    require(rows[a]["names"][dest.index(ROW[i])] == rows[ROW[i]]["symbol"], "row cleanup symbol")
            ops = list(md.disasm_lite(image.body(a, specs[a][0]), a))
            checks = [j for j, (_, _, op, args) in enumerate(ops) if op == "cmp" and args.endswith(", 0x38e3")]
            require(len(checks) == 1, "preallocation limit")
            j = checks[0]
            require(ops[j+1][2] == "mov" and ops[j+1][3].endswith(", 0x38e3") and ops[j+2][2] == "cmovb",
                    "preallocation minimum")
    for first, second in (COPIED, CLEAN, VEC, SHRINK, SORT):
        require(rows[first] == dict(rows[second], start=first), "shared compiler record")
    builder = pair(image, md, *BUILD)
    require(builder["size"] == 442, "builder extent")
    secondary = []
    for off in (0x68, 0xC0, 0xF5, 0x14D, 0x173, 0x188):
        x, y = (int(s, 16) for s in builder["destinations"][hex(off)])
        secondary.append(pair(image, md, x, y))
    require([item["size"] for item in secondary] == [180, 462, 362, 270, 94, 94], "builder helpers")
    for index, helpers in ((0, VEC), (2, SHRINK), (3, SORT)):
        require([secondary[index][k] for k in ("first", "second")] == list(map(hex, helpers)), "builder edges")
    require(uc.differences(image.frame(ROW[0]), image.frame(ROW[1])) == ["cfa"], "distinct row frames")
    return dict(dispatch=dispatch, builder=builder, secondary=secondary,
                cleanup={hex(a): cleanup(image, md, a) for a in ROW})


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target digest")
    specs = plan()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    calls(image, md, specs)
    sizes = {a: v[0] for a, v in specs.items()}
    ledger = shared["check"](doc["rows"], image, sizes)
    rows = {r["start"]: r for r in doc["rows"]}
    require(Counter(k for row in rows.values() for _, k in row["relocations"]) == {2: 10, 4: 66, 9: 70},
            "field counts")
    hashes = {hex(a): place(image, md, specs[a], row) for a, row in rows.items()}
    return dict(placed_sha256=hashes, **paths(image, md, specs, rows)), ledger


def main():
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
              len(row["relocations"]), "fields")
    print("16 complete symbols, 7629 placed bytes, 146 fields, six Foundation readers.")
    print("Cleanup exits by input", summary["cleanup"])


if __name__ == "__main__":
    check_manifest()
    main()
