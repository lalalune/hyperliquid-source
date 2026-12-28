# SPDX-License-Identifier: MIT
"""RE-012 #3927. Rebuild the two connection work destructors and their switches."""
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

# Rust v0 token, complete FDE length, ELF field count.
WORK = (0x2AA59F0, 0x2AA7750)
TABLE = {WORK[0]: 0x60344C, WORK[1]: 0x60349C}
FUNCTIONS = {
    WORK[0]: ("8workloadKj5_", 1206, 50),
    WORK[1]: ("8workloadKj6_", 1206, 50),
    0x2AC0710: ("4FullE", 154, 7),
    0x2AAD8A0: ("3BoxNt", 71, 4),
    0x2AC07C0: ("5stage9operation0", 239, 8),
}
# Direct boundaries outside the five comparisons.
CALLS = {
    "6StreamE": 0x2AB9750, "3EndE": 0x2A949B0, "6PermitE": 0x2AC0F60,
    "4LeafKj14_": 0x2AC5520, "4LeafKj15_": 0x2ABFA20, "3UnwKj1ecf_": 0x2A95C40,
    "4LeafKj14d_": 0x2A9E630, "3UnwKj14a_": 0x2A9D0A0,
    "4LeafKj14e_": 0x2A9DE10, "4LeafKj14b_": 0x2AA3F90,
    "_Unwind_Resume": 0x63F0A50,
}
SLOTS = {
    "4CellKj1_": (0x64E7278, 0x5A8E3C0),
    "4CellKj2_": (0x64E72D8, 0x5A8E750),
    "4CellKj3_": (0x64E7280, 0x5A8E230),
    "4CellKj4_": (0x64E7208, 0x5A8C110),
    "4CellKj5_": (0x64E7270, 0x5A8C9F0),
    "4CellKj6_": (0x64E7200, 0x5A8EC60),
    "4CellKj7_": (0x64E4CB8, 0x5A8E7C0),
    "6SharedE": (0x64E5BE0, 0x5A8B8E0),
    "6PermitN": (0x64E7290, 0x4FB52E0),
    "_rjem_sdallocx": (0x64DF4A0, 0x635DE30),
    "16panic_in_cleanup": (0x64DF4C0, 0x1680CAB),
}


def digest(data):
    return sha256(data).hexdigest()


def extract(path):
    objects = [uc.Object(p.read_bytes()) for p in sorted(path.glob("app.app.*.rcgu.o"))]
    records, sections = {}, {}
    # A local symbol in a different object cannot stand in for the called body.
    obj, = [o for o in objects if any("8workloadKj5_" in f[0][0] for f in o.functions())]
    for va, (token, length, _) in FUNCTIONS.items():
        fn, = [f for f in obj.functions() if token in f[0][0] and "drop_in_place" in f[0][0]]
        _, sec, offset, size = fn
        require(offset == 0 and len(obj.section(sec)) == size == length, "text extent")
        sections[va] = sec
        item = W["function"](obj, fn)
        item["unwind"] = W["unwind"](obj.frame(sec, offset))
        if va in WORK:
            kind, sym, add = obj.relocations(sec)[28]
            index = obj.syms[sym][2]
            require((kind, add) == (2, -4) and obj.section_name(index) == ".rodata."+item["name"]
                    and obj.section(index) == bytes(32), "table input")
            cells = []
            for at, (kind, sym, add) in sorted(obj.relocations(index).items()):
                require(at == 4*len(cells) and kind == 2 and obj.syms[sym][2:4] == (sec, 0),
                        "local table cell")
                cells.append(add)
            item["addends"] = cells
        records[hex(va)] = item
    for va in WORK:
        for at, dest in ((0x4B, 0x2AC0710), (0xCA, 0x2AC07C0), (0x349, 0x2AAD8A0)):
            _, sym, _ = obj.relocations(sections[va])[at]
            require(obj.syms[sym][2:4] == (sections[dest], 0), "local call section")
    return records


def build(mode):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp) / "probe"
        subprocess.run(["bash", HERE/"build.sh", out, mode], cwd=ROOT, check=True)
        return extract(out)


def table(image, va, item):
    code = bytes.fromhex(item["body"])
    insns = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(code, 0))
    require(len(insns) == 263 and sum(i.size for i in insns) == 1206, "full decode")
    starts = {i.address for i in insns}
    cells, cases = bytearray(), []
    for j, add in enumerate(item["addends"]):
        case = add - 4*j
        require(case in starts, "case boundary")
        cases.append(case)
        cells.extend(struct.pack("<i", va+add-(TABLE[va]+4*j)))
    pos = image._offset(".rodata", TABLE[va])
    require(len(cells) == 32 and cells == image.data[pos:pos+32], "table placement")
    return bytes(cells), cases


def bind(image, va, item, field, local):
    name, kind, add = field["symbol"], field["kind"], field["addend"]
    require(add == -4, "operand addend")
    if kind == 2:
        require(va in WORK and field["offset"] == 28 and name == ".rodata."+item["name"],
                "switch symbol")
        return TABLE[va], TABLE[va]
    if kind == 9:
        (slot, dest), = [pair for token, pair in SLOTS.items() if token in name]
        require(image.slots[slot] == hex(dest), "GOT binding")
        return slot, dest
    require(kind == 4, "branch kind")
    symbol = name.removeprefix(".text.")
    if symbol in local:
        dest = local[symbol]
    else:
        dest, = [target for token, target in CALLS.items() if token in name]
    require(dest in image.fdes or dest == 0x63F0A50, "branch entry")
    return dest, dest


def place(image, va, compiler):
    item = compiler[hex(va)]
    token, length, count = FUNCTIONS[va]
    code = bytearray.fromhex(item["body"])
    require(len(code) == length and image.fdes[va]["end"] == va+length
            and token in item["name"] and len(item["fields"]) == count, "body extent")
    require(W["unwind"](image.frame(va)) == item["unwind"], "unwind")
    target = image.body(va, length)
    local = {compiler[hex(a)]["name"]: a for a in FUNCTIONS if a not in WORK}
    raw = sum(a == b for a, b in zip(code, target, strict=True))
    positions, fields = set(), []
    for field in item["fields"]:
        at = field["offset"]
        require(0 <= at <= length-4 and code[at:at+4] == bytes(4), "object operand")
        positions.update(range(at, at+4))
        base, dest = bind(image, va, item, field, local)
        struct.pack_into("<i", code, at, base+field["addend"]-(va+at))
        fields.append(dict(field, address=base, destination=dest))
    require(len(positions) == 4*count, "operand overlap")
    require(all(x == y or i in positions for i, (x, y) in enumerate(zip(code, target))), "fixed bytes")
    require(code == target, "placed bytes")
    return bytes(code), dict(start=va, end=va+length, fde=image.fdes[va], fields=fields,
                             raw_equal=raw, fixed_equal=length-len(positions), placed_sha256=digest(code))


def check_poll(image, poll):
    # RBX + 0x10a8 (inner frame) + 0x70 (work field). Check observed accesses
    # from both poll FDEs without assuming the same instruction offsets.
    select = (
        ("lea", "rdx, [rbx + 0x1118]"),
        ("movzx", "eax, byte ptr [rbx + 0x127a]"),
        ("mov", "dword ptr [rbx + 0x127c], 0x10000"),
        ("mov", "byte ptr [rbx + 0x127d], 1"),
        ("mov", "byte ptr [rbx + 0x127f], 1"),
        ("cmp", "byte ptr [rbx + 0x15d0], 3"),
        ("cmp", "byte ptr [rbx + 0x15b8], 3"),
        ("cmp", "byte ptr [rbx + 0x1598], 3"),
        ("movupd", "xmmword ptr [rbx + 0x1258], xmm0"),
        ("mov", "byte ptr [rbx + 0x127a], cl"),
    )
    size = image.fdes[poll]["end"] - poll
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    insns = list(decoder.disasm(image.body(poll, size), poll))
    require(sum(i.size for i in insns) == size, "poll extent")
    matches = [(i.address, i.mnemonic, i.op_str) for i in insns if (i.mnemonic, i.op_str) in select]
    require({(m, s) for _, m, s in matches} == set(select), "poll fields")
    return [list(row) for row in matches]


def compare(image, compiler):
    previous = HERE.parent/"RE-012-i3927-cancellation-pairs/pairs.json"
    prior = json.loads(previous.read_bytes())
    pair, = [p for p in prior["pairs"] if p["starts"] == list(WORK)]
    require(prior["target_sha256"] == uc.SHA256, "pair target")
    records, helpers = [], []
    placed, tables = bytearray(), bytearray()
    for va in FUNCTIONS:
        code, record = place(image, va, compiler)
        if va not in WORK:
            helpers.append(record)
            continue
        index = WORK.index(va)
        cells, cases = table(image, va, compiler[hex(va)])
        require(cases == pair["cases"] and digest(code) == pair["sha256"][index], "prior decode")
        callers = pair["callers"][index]
        require(len(callers) == 7, "caller count")
        for parent, offset, kind in callers:
            site = parent+offset
            opcode, disp = struct.unpack("<Bi", image.body(site, 5))
            require(parent <= site <= image.fdes[parent]["end"]-5 and
                    opcode == {"call": 0xe8, "jmp": 0xe9}[kind] and site+5+disp == va,
                    "caller destination")
        poll = (0x2ACCEE0, 0x2AD0DB0)[index]
        require(sum(parent == poll for parent, _, _ in callers) == 2, "poll callers")
        record.update(table=TABLE[va], table_sha256=digest(cells), cases=cases, callers=callers,
                      poll=poll, poll_fields=check_poll(image, poll))
        placed.extend(code)
        tables.extend(cells)
        records.append(record)
    changed = []
    for left, right, old in zip(*(r["fields"] for r in records), pair["fields"], strict=True):
        require([left["offset"], left["address"], right["address"]] == [old[0], *old[2:]],
                "prior operand")
        if left["address"] != right["address"]:
            changed.append(left["offset"])
    require(changed == [28, 63, 502, 1015], "copy-specific operands")
    return bytes(placed), bytes(tables), dict(target_sha256=uc.SHA256, records=records,
                                             helpers=helpers, differing_operands=changed)


def control(compiler, shift):
    changed = {}
    for va in WORK:
        a, b = compiler[hex(va)], shift[hex(va)]
        require(a["fields"] == b["fields"] and a["addends"] == b["addends"], "control layout")
        body, other = bytes.fromhex(a["body"]), bytes.fromhex(b["body"])
        diff = [i for i, (x, y) in enumerate(zip(body, other, strict=True)) if x != y]
        require(diff == [184, 852] and all(body[i] == 0x67 and other[i] == 0x66 for i in diff),
                "permit control")
        changed[hex(va)] = diff
    return changed


def main():
    check_manifest()
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    image = uc.load_target()
    if args.write or args.rebuild:
        compiler = build("normal")
        shifted = build("shift")
        shift = {hex(va): shifted[hex(va)] for va in WORK}
    else:
        compiler = json.loads((HERE/"compiler.json").read_bytes())
        shift = json.loads((HERE/"shift.json").read_bytes())
    code, tables, result = compare(image, compiler)
    result["permit_control"] = control(compiler, shift)
    for name, data in [("compiler.json", compiler), ("shift.json", shift),
                       ("records.json", result), ("placed.bin", code), ("tables.bin", tables)]:
        content = data if isinstance(data, bytes) else (json.dumps(data, indent=2)+"\n").encode()
        if args.write:
            (HERE/name).write_bytes(content)
        require((HERE/name).read_bytes() == content, name)
    print("Linux x86-64 node #115", uc.SHA256)
    for row in result["records"] + result["helpers"]:
        print(hex(row["start"]), row["end"]-row["start"], "bytes,", row["raw_equal"],
              "raw equal,", row["fixed_equal"], "fixed equal,", len(row["fields"]), "fields, unwind equal")
        if "table" in row:
            print("  table", hex(row["table"]), row["cases"], "callers", len(row["callers"]),
                  "poll accesses", len(row["poll_fields"]))
    print("Placed", len(code), digest(code), "tables", len(tables), digest(tables))
    print("Different destinations", result["differing_operands"])
    print("Permit control", result["permit_control"])


if __name__ == "__main__":
    main()
