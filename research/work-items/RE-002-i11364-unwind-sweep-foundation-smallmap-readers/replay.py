"""RE-001 #3906 / RE-002 #11364. Five linked SmallMap reader FDEs in Linux node #115."""
import argparse
from collections import Counter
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
TEXT, ANNOTATION, BINARY, TWIN, JSON = 0x278AEB0, 0x27A3A60, 0x27B7180, 0x27B79B0, 0x27BE710
# Size, caller FDE, call PC, grow_one slot, constructor, stride.
PLAN = {
    TEXT:       (983, 0x1C00700, 0x1C00835, 0x64E6528, 0x2DACEE0, 48),
    ANNOTATION: (699, 0x2D5C5D0, 0x2D5C805, 0x64E67D8, 0x2DAE0D0, 120),
    BINARY:    (1028, 0x1923450, 0x1923585, 0x64E6930, 0x2DA7D40, 40),
    TWIN:       (983, 0x1A0D880, 0x1A0D9B5, 0x64E6670, 0x2DA67E0, 48),
    JSON:       (768, 0x2D88950, 0x2D88B85, 0x64E6930, 0x2DA7D40, 40),
}
SIZES = {a: p[0] for a, p in PLAN.items()}
GROW = {48: 0x43BC3D0, 120: 0x43BCBB0, 40: 0x43BBC60}
DIRECT = {
    0x17BBB80: "deserialize_option", 0x17CDD10: "deserialize_newtype_struct",
    0x17D0760: "deserialize_newtype_struct", 0x1BBA6D0: "any_inner",
    0x18BDB30: "6custom", 0x2E322D0: "6custom", 0x1D75420: "peek_error",
    0x1DB9350: "has_next_key", 0x1DBB230: "next_value_seed", 0x1DBE640: "MapKey",
    0x22A83B0: "5Range", 0x63F0A50: "_Unwind_Resume",
    **dict.fromkeys([0x230AC20, 0x2775140, 0x2777C60, 0x277C0D0, 0x277D7D0, 0x2783680], "drop_in_place"),
    **dict.fromkeys([p[4] for p in PLAN.values()], "5build5build"),
}


def model(a):
    return "option-string" if a in (TEXT, TWIN) else "annotation-json"


def rebuild(root, image):
    objects, rows = {}, []
    for a, n in SIZES.items():
        name = model(a)
        if name not in objects:
            paths = sorted((root/name).glob("map_rows_bin.map_rows.map_rows.*.rcgu.o"))
            objects[name] = [uc.Object(p.read_bytes()) for p in paths]
        row = base["extract"](objects[name], name, a, n, image)
        row["packet"] = HERE.name
        rows.append(row)
    return dict(target_sha256=uc.SHA256, rows=rows)


def literal(image, dest, data):
    if dest in (0x5F7454, 0x64229E8):
        base["literal"](image, dest, data)
        return
    if dest == 0x641CCB0:
        message = b"failed to fill whole buffer"
        desc = struct.pack("<QQQ", 0, len(message), 37)
        pos = image._offset(".data.rel.ro", dest)
        require(data == [desc.hex(), message.hex()] and image.data[pos:pos+24] == desc, "read error descriptor")
        require(image.slots.get(dest) == "0x5c8728", "read error pointer")
        dest = 0x5C8728
    else:
        message = {0x45A114: b"Spot", 0x5F174D: b"Unvalidated"}[dest]
        require(data == [message.hex()], "key name")
    pos = image._offset(".rodata", dest)
    require(image.data[pos:pos+len(message)] == message, "literal bytes")


def context(image, md, a):
    n, parent, pc, slot, builder, stride = PLAN[a]
    require(parent <= pc <= parent + image.frame(parent)["range"] - 5, "caller bounds")
    ins = list(md.disasm_lite(image.body(parent, pc+5-parent), parent))
    require(ins[-1] == (pc, 5, "call", hex(a)), "caller binding")
    grow = GROW[stride]
    require(image.slots.get(slot) == hex(grow) and image.frame(grow)["range"] == 100, "growth slot")
    ins = list(md.disasm_lite(image.body(grow, 100), grow))
    require((grow+0x2C, 6, "mov", f"r9d, {stride:#x}") in ins, "row stride")
    fields = references(md, image.body(a, n), a)
    require(list(fields.values()).count(slot) == list(fields.values()).count(builder) == 1, "reader edges")
    return fields


def place(row, fields, image):
    a = row["start"]
    raw = bytearray.fromhex(row["body"])
    require(row["packet"] == HERE.name and row["model"] == model(a), "model")
    kind = "StrRead" if a in (JSON, ANNOTATION) else "ReadRefReader"
    types = {40: ("4Spot", "5Range"), 48: ("Unvalidated", "4Coin"), 120: ("4Perp", "10Annotation")}
    require(not row["aliases"] and all(s in row["symbol"] for s in
            ("10MapVisitor", "9visit_map", kind, *types[PLAN[a][5]])), "reader role")
    lo, hi, limit = row["fde"]
    require(0 <= lo < hi <= limit and hi-lo == 16+len(bytes.fromhex(row["frame"]["cfa"])), "object FDE")
    data = iter(row["data"])
    for (i, k), name, add, (off, d) in zip(row["relocations"], row["names"], row["addends"],
                                            fields.items(), strict=True):
        require(i == off and add == -4 and raw[i:i+4] == bytes(4), "field")
        if k == 2:
            require("anon." in name, "constant symbol")
            literal(image, d, next(data))
        elif k == 4:
            require(raw[i-1] == 0xE8 and DIRECT[d] in name, "call role")
            require(d == 0x63F0A50 or d in image.fdes, "callee extent")
        elif k == 9:
            role = "grow_one" if d in {p[3] for p in PLAN.values()} else base["SLOTS"][d][1]
            # The cleanup paths also cache the deallocator in r15.
            cached = d == 0x64DF4A0 and raw[i-3:i] == b"\x4c\x8b\x3d"
            require((raw[i-2:i] == b"\xff\x15" or cached) and role in name, "GOT operand")
        else:
            raise ValueError("unknown relocation")
        struct.pack_into("<i", raw, i, d+add-(a+i))
    require(next(data, None) is None, "extra constant")
    require(raw == image.body(a, SIZES[a]), "placed code")
    return dict(sha256=sha256(raw).hexdigest(), destinations={hex(i): hex(d) for i, d in fields.items()})


def compare(doc, image):
    require(doc["target_sha256"] == uc.SHA256, "target digest")
    rows = doc["rows"]
    verdicts = shared["check"](rows, image, SIZES)
    base["imports"](image)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    fields = {a: context(image, md, a) for a in PLAN}
    placed = {hex(r["start"]): place(r, fields[r["start"]], image) for r in rows}
    require(Counter(k for r in rows for _, k in r["relocations"]) == {2: 10, 4: 52, 9: 27}, "field census")
    left, right = (next(r for r in rows if r["start"] == a) for a in (TEXT, TWIN))
    require({**left, "start": TWIN} == right, "same compiler witness")
    delta = [i for i, d in fields[TEXT].items() if d != fields[TWIN][i]]
    require(delta == [0x182, 0x1D9], "twin destinations")
    return placed, verdicts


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
              len(row["relocations"]), "fields")
    print("4 compiler visitors, 5 target FDEs, 4461 placed bytes, 89 operands.")
    print("Wrapped string copies differ in growth slot and constructor at +0x182 and +0x1d9.")


if __name__ == "__main__":
    main()
