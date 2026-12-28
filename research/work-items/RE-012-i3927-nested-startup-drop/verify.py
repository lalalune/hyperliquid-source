# SPDX-License-Identifier: MIT
"""RE-012 #3927. Place both startup dispatches and compare the nested drops."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

import capstone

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

START, TABLE = 0x2C85400, 0x60AFE0
# Rust v0 name fragments, complete FDE sizes, relocation counts.
FUNCTIONS = {
    START: ("6joined0", 1504, 53),
    0x2C826A0: ("5setup0", 176, 7),
    0x2CA66B0: ("7startup0", 201, 8),
    0x2CA6E30: ("3F13EEEB", 3464, 96),
    0x2C821C0: ("6OwnersE", 137, 8),
    0x2CA0990: ("5BlockE", 248, 12),
    0x2C9DC80: ("8JoinPairE", 93, 4),
}
SLOTS = {
    "6ConfigE9drop_slow": (0x64E7220, 0x5A8EEF0),
    "6RemoteE9drop_slow": (0x64E7250, 0x5A8CDB0),
    "5LocalE9drop_slow": (0x64E5BE0, 0x5A8B8E0),
    "_rjem_sdallocx": (0x64DF4A0, 0x635DE30),
    "16panic_in_cleanup": (0x64DF4C0, 0x1680CAB),
}


def digest(data):
    return sha256(data).hexdigest()


def extract(path):
    objects = [uc.Object(p.read_bytes()) for p in sorted(path.glob("app.app.*.rcgu.o"))]
    records = {}
    for va, (token, length, _) in FUNCTIONS.items():
        (obj, fn), = [(obj, fn) for obj in objects for fn in obj.functions()
                      if "drop_in_place" in fn[0][0] and token in fn[0][0] and fn[3] == length]
        _, sec, offset, size = fn
        require(offset == 0 and len(obj.section(sec)) == size, "text extent")
        item = W["function"](obj, fn)
        item["unwind"] = W["unwind"](obj.frame(sec, offset))
        if va == START:
            index, = {obj.syms[sym][2] for kind, sym, _ in obj.relocations(sec).values() if kind == 2}
            require(obj.section_name(index) == ".rodata."+item["name"] and
                    obj.section(index) == bytes(48), "switch section")
            cells = []
            for at, (kind, sym, add) in sorted(obj.relocations(index).items()):
                require(at == 4*len(cells) and kind == 2 and obj.syms[sym][2:4] == (sec, 0),
                        "switch to joined text")
                cells.append(add)
            item["table_addends"] = cells
        records[hex(va)] = item
    return records


def build(shift):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp) / "probe"
        subprocess.run(["bash", HERE/"build.sh", out, "shift" if shift else "normal"],
                       cwd=ROOT, check=True)
        return extract(out)


def callers(image):
    out = []
    for parent, site in ((0x2C8E900, 0x2C8E907), (0x2CA8FF0, 0x2CA903D),
                         (0x2CBBBE0, 0x2CBC0CA), (0x2CBBBE0, 0x2CBFB72)):
        code = image.body(site, 10)
        require(parent <= site < image.fdes[parent]["end"]-9 and code[0] == 0xE8 and
                site+5+struct.unpack_from("<i", code, 1)[0] == START, "incoming call")
        if site != 0x2CBFB72:
            require(code[5:] == bytes.fromhex("be58110000"), "box release extent")
        else:
            require(image.body(site-8, 8) == bytes.fromhex("488dbc24a0060000"), "stack copy")
        out.append([parent, site, code.hex()])
    return out


def fixed(image, va, item):
    token, size, count = FUNCTIONS[va]
    body = bytes.fromhex(item["body"])
    require(len(body) == size and image.fdes[va]["end"] == va+size and
            len(item["fields"]) == count and token in item["name"], "function extent")
    require(W["unwind"](image.frame(va)) == item["unwind"], "unwind")
    target = image.body(va, size)
    positions = set()
    for field in item["fields"]:
        at, kind = field["offset"], field["kind"]
        require(kind in (2, 4, 9) and 0 <= at <= size-4 and body[at:at+4] == bytes(4),
                "compiler field")
        positions.update(range(at, at+4))
    require(len(positions) == 4*count, "field overlap")
    diff = [j for j, (a, b) in enumerate(zip(body, target, strict=True)) if a != b]
    require(all(j in positions for j in diff), "fixed bytes")
    return dict(start=va, length=size, raw_equal=size-len(diff), fixed_equal=size-len(positions),
                fields=count, target_sha256=digest(target), source_sha256=digest(body))


def tables(image, item):
    code = bytes.fromhex(item["body"])
    instructions = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(code, 0))
    starts = {ins.address for ins in instructions}
    require(sum(ins.size for ins in instructions) == len(code) and
            len(item["table_addends"]) == 12, "switch extent")
    cells, cases = bytearray(), []
    for i, add in enumerate(item["table_addends"]):
        case = add - 4*(i % 6)
        require(case in starts, "local switch case")
        cases.append(case)
        cells.extend(struct.pack("<i", START + add - (TABLE + 4*i)))
    pos = image._offset(".rodata", TABLE)
    require(cells == image.data[pos:pos+48], "switch placement")
    return bytes(cells), [cases[:6], cases[6:]]


def compare(image, records):
    summary = [fixed(image, va, records[hex(va)]) for va in FUNCTIONS]
    joined = records[hex(START)]
    data, cases = tables(image, joined)
    code = bytearray.fromhex(joined["body"])
    local = {records[hex(va)]["name"]: va for va in FUNCTIONS if va != START}
    seen, fields = set(), []
    for field in joined["fields"]:
        name, kind, add = field["symbol"], field["kind"], field["addend"]
        at = field["offset"]
        if kind == 2:
            require(name == ".rodata."+joined["name"] and (at, add) in ((25, -4), (111, 20)),
                    "switch reference")
            base = TABLE
            destination = base + add + 4
        elif kind == 4:
            require(add == -4, "call addend")
            if name == "_Unwind_Resume":
                base = 0x63F0A50
            else:
                symbol = name.removeprefix(".text.")
                require(symbol in local, "cleanup symbol")
                base = local[symbol]
                seen.add(base)
            destination = base
        else:
            (base, destination), = [pair for key, pair in SLOTS.items() if key in name]
            require(add == -4 and image.slots[base] == hex(destination), "GOT placement")
        struct.pack_into("<i", code, at, base+add-(START+at))
        fields.append(dict(field, address=base, destination=destination))
    require(seen == set(local.values()) and bytes(code) == image.body(START, len(code)), "placed bytes")
    result = dict(target_sha256=uc.SHA256, start=START, end=START+len(code), fde=image.fdes[START],
                  callers=callers(image), comparisons=summary, fields=fields, cases=cases,
                  placed_sha256=digest(code), tables_sha256=digest(data))
    return bytes(code), data, result


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    image = uc.load_target()
    print("Linux x86-64 node #115", uc.SHA256)
    if args.rebuild or args.write:
        records = build(False)
        control = build(True)[hex(START)]
    else:
        records = json.loads((HERE/"compiler.json").read_bytes())
        control = json.loads((HERE/"shift.json").read_bytes())
    code, data, result = compare(image, records)
    body = bytes.fromhex(records[hex(START)]["body"])
    negative = bytes.fromhex(control["body"])
    differences = [i for i, (a, b) in enumerate(zip(body, negative, strict=True)) if a != b]
    require(len(differences) == 10 and all(body[i] in (34, 35) and negative[i] == body[i]+1
                                           for i in differences), "saved flag control")
    result["shift_differences"] = differences
    for name, record in [("compiler.json", records), ("shift.json", control),
                         ("records.json", result), ("placed.bin", code), ("tables.bin", data)]:
        content = record if isinstance(record, bytes) else (json.dumps(record, indent=2)+"\n").encode()
        if args.write:
            (HERE/name).write_bytes(content)
        require((HERE/name).read_bytes() == content, name)
    for row in result["comparisons"]:
        print(hex(row["start"]), row["length"], "bytes,", row["raw_equal"], "raw equal,",
              row["fixed_equal"], "fixed equal,", row["fields"], "fields, unwind equal")
    print("Placed 1504 bytes", digest(code), "and 48 bytes", digest(data))
    print("Local cases", result["cases"], "changed flag offsets", differences)


if __name__ == "__main__":
    main()
