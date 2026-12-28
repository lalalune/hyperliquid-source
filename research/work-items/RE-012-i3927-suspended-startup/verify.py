# SPDX-License-Identifier: MIT
"""RE-012 #3927. Two placements of the same suspended startup destructor."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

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
ROOT = HERE.parents[2]
W = runpy.run_path(str(HERE.parent / "RE-012-i3927-thread-closure-tables/witness.py"))
import unwind_compare_115 as uc
from unwind_compare_115 import require

# Symbol fragment, complete function extent and number of relocation fields.
FUNCTIONS = {
    "suspended": ("9suspended0", 1042, 41),
    "state": ("5StateE", 693, 26),
    "both": ("4BothE", 103, 5),
    "view": ("4ViewE", 168, 5),
    "view_group": ("5ViewG", 168, 5),
    "tree": ("3B20", 139, 1),
}
STARTS = (0x2AA1170, 0x2C8D400)
DIRECT = {
    "7Connect": (0x2AC5980, 0x2CA8740),
    "3OutKjb_": (0x2AB60F0, 0x2C9B240),
    "3OutKja_": (0x2AB6020, 0x2C9B0E0),
    "3OutKj9_": (0x2AC3360, 0x2CA6BA0),
    "3OutKj8_": (0x2AC0360, 0x2CA3EF0),
    "3OutKj7_": (0x2AC03F0, 0x2CA3F80),
    "3OutKj6_": (0x2AC1E10, 0x2CA5680),
    "3OutKj5_": (0x2A96B10, 0x2C84AC0),
    "3OutKj4_": (0x2AC6260, 0x2CA8CA0),
    "3OutKj3_": (0x2A93D90, 0x2C82910),
    "3OutKj2_": (0x2A93F30, 0x2C82AB0),
    "3BigKj1_": (0x2ABB930, 0x2C9F120),
    "5StateE": (0x2A97D80, 0x2C86020),
    "4BothE": (0x2AB5540, 0x2C9AA20),
    "4ViewE": (0x2ABC340, 0x2CA02F0),
    "5ViewG": (0x2ABC340, 0x2CA02F0),
    "3A20": (0x24726C0,)*2,
    "3B20": (0x246E3A0,)*2,
    "dying_next": (0x2447F90,)*2,
    "_Unwind_Resume": (0x63F0A50,)*2,
}
SLOTS = {
    "1AE9drop_slow": (0x64E6F20, 0x5A8CA60),
    "1BE9drop_slow": (0x64E7250, 0x5A8CDB0),
    "1CE9drop_slow": (0x64E7220, 0x5A8EEF0),
    "1DE9drop_slow": (0x64E7258, 0x5A8E800),
    "1EE9drop_slow": (0x64E7260, 0x5A8E320),
    "16panic_in_cleanup": (0x64DF4C0, 0x1680CAB),
}


def digest(data):
    return sha256(data).hexdigest()


def extract(path, shift):
    objects = [uc.Object(p.read_bytes()) for p in sorted(path.glob("app.app.*.rcgu.o"))]
    records = {}
    for key, (token, length, _) in FUNCTIONS.items():
        if shift and key != "suspended":
            continue
        (obj, fn), = [(o, f) for o in objects for f in o.functions()
                      if token in f[0][0] and f[3] == length]
        _, sec, offset, size = fn
        require(offset == 0 and len(obj.section(sec)) == size, "text extent")
        item = W["function"](obj, fn)
        item["unwind"] = W["unwind"](obj.frame(sec, offset))
        if key == "state":
            idx, = {obj.syms[sym][2] for kind, sym, _ in obj.relocations(sec).values() if kind == 2}
            item["constant"] = obj.section(idx).hex()
        records[key] = item
    return records


def build(shift):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp) / "probe"
        subprocess.run(["bash", HERE/"build.sh", out, "shift" if shift else "normal"],
                       cwd=ROOT, check=True)
        return extract(out, shift)


def bind(image, branch, field):
    name, kind, add = field["symbol"], field["kind"], field["addend"]
    if kind == 4:
        require(add == -4, "branch addend")
        if "dying_next" in name:
            name = "dying_next"
        targets, = [pair for key, pair in DIRECT.items() if key in name]
        va = targets[branch]
        require(va in image.fdes or va == 0x63F0A50, "direct entry")
        return va, va
    if kind == 9:
        (base, dest), = [pair for key, pair in SLOTS.items() if key in name]
        require(add == -4 and image.slots[base] == hex(dest), "GOT binding")
        return base, dest
    require(kind == 2 and "anon." in name and add in (12, -4), "constant field")
    return 0x457D20, 0x457D20 + add + 4


def place(image, branch, key, item):
    token, size, count = FUNCTIONS[key]
    start = STARTS[branch] if key == "suspended" else DIRECT[token][branch]
    code = bytearray.fromhex(item["body"])
    require(len(code) == size and image.fdes[start]["end"] == start+size and
            token in item["name"] and len(item["fields"]) == count, "function extent")
    require(W["unwind"](image.frame(start)) == item["unwind"], "unwind")
    if key == "state":
        pos = image._offset(".rodata", 0x457D20)
        require(image.data[pos:pos+32] == bytes.fromhex(item["constant"]) ==
                bytes([1])+bytes(31), "capture constant")
    target = image.body(start, size)
    raw_equal = sum(a == b for a, b in zip(code, target, strict=True))
    positions, fields = set(), []
    for field in item["fields"]:
        at = field["offset"]
        require(0 <= at <= size-4 and code[at:at+4] == bytes(4), "object operand")
        positions.update(range(at, at+4))
        base, dest = bind(image, branch, field)
        struct.pack_into("<i", code, at, base+field["addend"]-(start+at))
        fields.append(dict(field, address=base, destination=dest))
    require(len(positions) == 4*count, "operand overlap")
    require(all(x == y or i in positions for i, (x, y) in enumerate(zip(code, target))), "fixed bytes")
    require(code == target, "placed bytes")
    return bytes(code), dict(role=key, start=start, end=start+size, raw_equal=raw_equal,
                             fixed_equal=size-len(positions), fde=image.fdes[start],
                             placed_sha256=digest(code), fields=fields)


def compare(image, compiler):
    prior = HERE.parent / "RE-012-i3927-cancellation-pairs/pairs.json"
    observed = json.loads(prior.read_bytes())
    pair, = [p for p in observed["pairs"] if p["starts"] == list(STARTS)]
    require(observed["target_sha256"] == uc.SHA256, "pair target")
    placed, records, helpers = bytearray(), [], []
    for branch, start in enumerate(STARTS):
        for key in FUNCTIONS:
            code, result = place(image, branch, key, compiler[key])
            if key != "suspended":
                helpers.append(result)
                continue
            require(result["placed_sha256"] == pair["sha256"][branch], "pair digest")
            callers = pair["callers"][branch]
            require(len(callers) == 4, "caller count")
            for parent, offset, kind in callers:
                site = parent+offset
                opcode, disp = struct.unpack("<Bi", image.body(site, 5))
                require(parent <= site <= image.fdes[parent]["end"]-5 and
                        opcode == {"call": 0xe8, "jmp": 0xe9}[kind] and
                        site+5+disp == start, "incoming reference")
            result["callers"] = callers
            placed.extend(code)
            records.append(result)
    differences = []
    for left, right, old in zip(*(r["fields"] for r in records), pair["fields"], strict=True):
        require([left["offset"], left["address"], right["address"]] == [old[0], *old[2:]],
                "observed operand")
        if left["address"] != right["address"]:
            differences.append(left["offset"])
    require(len(differences) == 26, "distinct placements")
    return bytes(placed), dict(target_sha256=uc.SHA256, records=records,
                               differing_destinations=differences, helpers=helpers)


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    image = uc.load_target()
    if args.write or args.rebuild:
        compiler = build(False)
        shift = build(True)["suspended"]
    else:
        compiler = json.loads((HERE/"compiler.json").read_bytes())
        shift = json.loads((HERE/"shift.json").read_bytes())
    code, result = compare(image, compiler)
    normal = compiler["suspended"]
    a, b = (bytes.fromhex(item["body"]) for item in (normal, shift))
    changes = [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]
    require(shift["fields"] == normal["fields"] and len(changes) == 29 and
            all(b[i]-a[i] == (8 if i == 39 else 4) for i in changes), "width control")
    result["width_control"] = changes
    for name, data in [("compiler.json", compiler), ("shift.json", shift),
                       ("records.json", result), ("placed.bin", code)]:
        content = data if isinstance(data, bytes) else (json.dumps(data, indent=2)+"\n").encode()
        if args.write:
            (HERE/name).write_bytes(content)
        require((HERE/name).read_bytes() == content, name)
    print("Linux x86-64 node #115", uc.SHA256)
    for r in result["records"] + result["helpers"]:
        print(hex(r["start"]), r["role"], r["end"]-r["start"], "bytes,", r["raw_equal"],
              "raw equal,", r["fixed_equal"], "fixed equal,", len(r["fields"]), "fields, unwind equal")
    print("Different destinations", len(result["differing_destinations"]), "of 41")
    print("Both placements", len(code), digest(code))
    print("Width control changed", len(changes), "bytes at", changes)


if __name__ == "__main__":
    main()
