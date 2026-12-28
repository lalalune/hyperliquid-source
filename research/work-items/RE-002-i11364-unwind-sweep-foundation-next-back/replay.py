"""RE-001 #3906 / RE-002 #11364. Borrowed L1Map reverse steps in node #115."""
import argparse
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

base = runpy.run_path(str(HERE.with_name("RE-002-i11364-unwind-sweep-foundation-json-maps") / "replay.py"))
shared, uc, require, references = (base[k] for k in ("shared", "uc", "require", "references"))
# Wrapper -> caller FDE, site count, tree iterator.
LOW, HIGH = 0x239A3D0, 0x514DC20
PLAN = {
    0x2666C80: (0x2D25620, 45, LOW),
    0x2666CD0: (0x2D25620, 46, LOW),
    0x4E2A4E0: (0x5A046F0, 43, HIGH),
    0x4E2A530: (0x5A03FA0, 43, HIGH),
}
TREES = {LOW: (0x642FBD8, 0x642ED98), HIGH: (0x64A3730, 0x64A2B10)}
PANIC = 0x64DF830
CONTROLS = {"4IteryAhj18_": {0x32: 0xE0}, "4IteryAhj28_": {0x32: 0xD0},
            "4IterAyj2_Ahj18_": {0x3D: 16, 0x48: 16}}


def rebuild(root, image):
    objects = [uc.Object(p.read_bytes()) for p in sorted(root.glob("probe.*.rcgu.o"))]

    def extract(a, n, name=None):
        record = base["extract"](objects, "node115-base", a, n, image, symbol_filter=name)
        record["packet"] = HERE.name
        return record

    names = [s for obj in objects for symbols, _, _, size in obj.functions() for s in symbols
             if size == 74 and "l1_map_iter" in s and "9next_back" in s]
    require(len(names) == 4, "specializations")
    controls = {}
    for role in CONTROLS:
        name, = [s for s in names if role in s]
        controls[role] = extract(min(PLAN), 74, name)
    return dict(target_sha256=uc.SHA256, rows=[extract(a, 74) for a in PLAN],
                trees=[extract(a, 693) for a in TREES], controls=controls)


def callers(image, md):
    sites = {a: [] for a in PLAN}
    for parent in sorted({p for p, _, _ in PLAN.values()}):
        n = image.frame(parent)["range"]
        end = parent
        for pc, size, ins, op in md.disasm_lite(image.body(parent, n), parent):
            require(pc == end, "caller instruction boundary")
            end += size
            if ins == "call" and op.startswith("0x") and int(op, 16) in sites:
                a = int(op, 16)
                require(size == 5 and PLAN[a][0] == parent, "direct caller")
                sites[a].append(hex(pc))
        require(end == parent+n, "caller decoding")
    require(all(len(sites[a]) == count for a, (_, count, _) in PLAN.items()), "site counts")
    return {hex(a): pcs for a, pcs in sites.items()}


def check_tree(row, image):
    # Both unwrap calls reference alloc's btree/navigate.rs, via distinct location objects.
    a = row["start"]
    path = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs\0"
    pos = image._offset(".rodata", 0x43A956)
    require(image.data[pos:pos+len(path)] == path, "navigation source")
    require(image.slots.get(PANIC) == "0x1680c10" and 0x1680C10 in image.fdes, "panic slot")
    for d, record, (line, col) in zip(TREES[a], row["data"], [(546, 52), (166, 35)], strict=True):
        pos = image._offset(".data.rel.ro", d)
        desc = struct.pack("<QQII", 0, len(path)-1, line, col)
        require(image.slots.get(d) == "0x43a956" and image.data[pos:pos+24] == desc, "linked location")
        require(record == [desc.hex(), path.hex()], "compiler location")
    require("btree3map" in row["symbol"], "tree iterator")
    require(row["relocations"] == [[666, 2], [672, 9], [681, 2], [687, 9]], "tree fields")
    require(all("anon." in s for s in row["names"][::2]) and
            all("unwrap_failed" in s for s in row["names"][1::2]), "panic roles")
    first, second = TREES[a]
    return [first, PANIC, second, PANIC]


def place(row, dest, image, md):
    a = row["start"]
    raw = bytearray.fromhex(row["body"])
    require(row["packet"] == HERE.name and row["model"] == "node115-base", "model")
    require(not row["aliases"] and "4IteryAhj20_" in row["symbol"] and "9next_back" in row["symbol"], "layout")
    begin, end, limit = row["fde"]
    require(0 <= begin < end <= limit and end-begin == 16+len(bytes.fromhex(row["frame"]["cfa"])), "object FDE")
    for (i, _), add, d in zip(row["relocations"], row["addends"], dest, strict=True):
        require(add == -4 and raw[i:i+4] == bytes(4), "relocation")
        struct.pack_into("<i", raw, i, d+add-(a+i))
    require(raw == image.body(a, len(raw)), "placed bytes")
    require(list(references(md, bytes(raw), a).items()) ==
            [(i, d) for (i, _), d in zip(row["relocations"], dest, strict=True)], "instruction fields")
    return dict(sha256=sha256(raw).hexdigest(), destinations=list(map(hex, dest)))


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target digest")
    wrappers = doc["rows"]
    ledger = shared["check"](wrappers, image, dict.fromkeys(PLAN, 74))
    shared["check"](doc["trees"], image, dict.fromkeys(TREES, 693))
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    placements = {}
    helpers = {r["start"]: r for r in doc["trees"]}
    for row in wrappers:
        a = row["start"]
        tree = PLAN[a][2]
        require({**wrappers[0], "start": a} == row, "same wrapper")
        require("node115_base11l1_map_iter" in row["symbol"] and row["names"] == [helpers[tree]["symbol"]],
                "wrapper to tree")
        require(row["relocations"] == [[5, 4]] and not row["data"], "wrapper fields")
        placements[hex(a)] = place(row, [tree], image, md)
    for a, row in helpers.items():
        placements[hex(a)] = place(row, check_tree(row, image), image, md)
    raw = bytes.fromhex(wrappers[0]["body"])
    require(raw[0x32] == 0xD8 and raw[0x3D] == raw[0x48] == 8, "row stride and offset")
    require(doc["controls"].keys() == CONTROLS.keys(), "control types")
    for role, expected in CONTROLS.items():
        ctrl = doc["controls"][role]
        require(role in ctrl["symbol"] and ctrl["relocations"] == [[5, 4]], "control type")
        trial = bytes.fromhex(ctrl["body"])
        delta = {i: x for i, (x, y) in enumerate(zip(trial, raw, strict=True)) if x != y}
        require(delta == expected, "layout control")
    return dict(callers=callers(image, md), placements=placements), ledger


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
    for a, sites in summary["callers"].items():
        print(a, len(sites), "calls, 74 bytes and unwind equal, tree", hex(PLAN[int(a, 16)][2]))
    print("177 direct calls, 296 wrapper bytes, 1386 tree bytes, 12 fields, 4 source locations.")
    print("Rejected three alternate row layouts. Four new Foundation unwind records.")


if __name__ == "__main__":
    main()
