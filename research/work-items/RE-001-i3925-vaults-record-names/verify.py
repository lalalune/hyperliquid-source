"""Audit the record names carried by three Rust objects at seven node #115 placements."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from x86_115 import load_image

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NAMES = {219: "Ownership", 248: "ParentVaultState", 581: "VaultRelationship"}
VARIANTS = {136: (0, b"normal"), 78: (1, b"child"), 274: (2, b"parent")}
# Binding addresses are disassembly inputs. Calls name code, indirect calls name slots.
BINDINGS = {
    0x17fdca0: (219, 0x641cf50, 0x641ce90, 0x17fbb40, 0x25dec70, 0x642e2b8),
    0x2f81d60: (219, 0x64625e0, 0x64624d0, 0x2f7fe90, 0x46a6d00, 0x6473f88),
    0x47d4bf0: (219, 0x64979a8, 0x64978f8, 0x47d2d20, 0x50bee00, 0x649cef8),
    0x184e180: (248, 0x641f170, 0x641ce90, 0x17fbb40, 0x25e0820, 0x642e2b8),
    0x2fd4b40: (248, 0x6464750, 0x64624d0, 0x2f7fe90, 0x46a8810, 0x6473f88),
    0x48257c0: (248, 0x6499b78, 0x64978f8, 0x47d2d20, 0x50bf6e0, 0x649cef8),
    0x2ed8c30: (581,),
}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def fields(n, *args):
    check(n in NAMES, "unknown record size")
    if n == 581:
        key, entry, grow = 0x45a144, 0x2ebd0a0, 0x2ef3770
        offsets = [71, 78, 129, 136, 149, 267, 274, 289, 317, 337, 419, 449, 481, 523, 565]
        kinds = [2, 2, 2, 2, 4, 2, 2, 4, 2, 4, 4, 9, 4, 4, 4]
        dest = [key, 0x6460f50, key, 0x6460f28, entry, key, 0x6460f78, entry, 0x45a158,
                0x2ec9560, grow, 0x64e0b08, grow, grow, grow]
    else:
        text, fmt, error, amount, loc = args
        if n == 219:
            offsets = [26, 33, 46, 76, 83, 99, 124, 209, 215]
            kinds = [2, 2, 4, 2, 2, 4, 4, 2, 9]
            dest = [text, fmt, error] * 2 + [amount, loc, 0x64df520]
        else:
            offsets = [31, 38, 56, 87, 160, 167, 177, 204, 238, 244]
            kinds = [2, 2, 4, 4] * 2 + [2, 9]
            dest = [text, fmt, error, amount] * 2 + [loc, 0x64df520]
    return list(zip(offsets, kinds, dest, strict=True))


def child(elf, symbol):
    return elf.get_section(symbol["st_shndx"])


def inspect(elf, section, n):
    syms = elf.get_section_by_name(".symtab")
    relocations = elf.get_section_by_name(".rela" + section.name)
    rows = []
    strings = {}
    for r in relocations.iter_relocations():
        off, kind = r["r_offset"], r["r_info_type"]
        check(r["r_addend"] == -4, "addend")
        rows.append((off, kind))
        symbol = syms.get_symbol(r["r_info_sym"])
        if kind in (4, 9):
            if n == 581:
                expected = {149: "serialize_entry", 289: "serialize_entry", 337: "serialize_entry",
                            449: "syntax"}.get(off, "do_reserve_and_handle")
            elif off in (124, 87, 204):
                expected = "3Ntl" if n == 219 else "7UsdcNtl"
            else:
                expected = "panic_const_add_overflow" if kind == 9 else "invalid_length"
            check(expected in symbol.name, (off, expected, symbol.name))
        elif off in (26, 76, 31, 160) or off in VARIANTS:
            data = child(elf, symbol)
            pointers = elf.get_section_by_name(".rela" + data.name)
            actual = {}
            for ptr in pointers.iter_relocations():
                check(ptr["r_info_type"] == 1 and ptr["r_addend"] == 0, "absolute pointer")
                base = syms.get_symbol(ptr["r_info_sym"])
                actual[ptr["r_offset"]] = child(elf, base).data()[base["st_value"]:]
            if n == 581:
                index, tag = VARIANTS[off]
                check(actual == {0: b"VaultRelationship", 16: tag}, actual)
                check(data.data() == struct.pack("<5Q", 0, 17, 0, len(tag), index), "tag metadata")
            else:
                text = f"struct {NAMES[n]} with 2 elements".encode()
                check(actual == {0: text}, actual)
                check(data.data() == struct.pack("<2Q", 0, len(text)), "expectation metadata")
            strings[off] = (data.data(), actual)
        elif n == 581:
            key = child(elf, symbol).data()[symbol["st_value"]:symbol["st_value"] + 4]
            check(key == (b"data" if off == 317 else b"type"), (off, key))
            strings[off] = (key, {})
    return rows, strings


def extract(directory):
    result = {}
    for path in (directory / "release/deps").glob("vault_readers-*.vault_readers*.rcgu.o"):
        with path.open("rb") as f:
            elf = ELFFile(f)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                n = sym["st_size"]
                if n not in NAMES or NAMES[n] not in sym.name:
                    continue
                check(("serialize" if n == 581 else "visit_seq") in sym.name, sym.name)
                check(n not in result, "use a clean build directory")
                section = child(elf, sym)
                check(sym["st_value"] == 0 and section.data_size == n, "whole section")
                result[n] = (section.data(), *inspect(elf, section, n))
    check(result.keys() == NAMES.keys(), "missing named bodies")
    return result


def digest(body):
    return hashlib.sha256(body).hexdigest()


def verify(build):
    objects = extract(build)
    image = load_image(expected=SHA)
    relative = image.relative()

    def read(va, size):
        start = image.offset(va)
        return image.blob[start:start + size]

    records = []
    for va, inputs in BINDINGS.items():
        n = inputs[0]
        raw, rows, strings = objects[n]
        check(image.exact_fde(va) == (va, va + n), "FDE")
        specs = fields(*inputs)
        check(rows == [(off, kind) for off, kind, dest in specs], "RELA positions or kind")
        placed = bytearray(raw)
        for off, kind, dest in specs:
            check(raw[off:off+4] == bytes(4), "nonzero input displacement")
            struct.pack_into("<i", placed, off, dest - 4 - (va + off))
            if off in strings:
                data, values = strings[off]
                check(read(dest, len(data)) == data, "metadata or key")
                for pos, value in values.items():
                    check(read(relative[dest + pos], len(value)) == value, "literal")
            if kind == 4:
                image.exact_fde(dest)
        target = read(va, n)
        check(placed == target, hex(va))
        for off, kind, dest in specs:
            changed = placed.copy()
            struct.pack_into("<i", changed, off, dest + 1 - 4 - (va + off))
            check(changed != target, "shifted operand matched")
        records.append(dict(start=hex(va), name=NAMES[n], size=n, unlinked=digest(raw),
                            placed=digest(placed), unlinked_equal=sum(x == y for x, y in zip(raw, target)),
                            bindings=[[off, kind, hex(dest)] for off, kind, dest in specs]))
        print(hex(va), NAMES[n], n, "bytes equal,", len(specs), "shifted operands rejected")
    return json.dumps(dict(target=SHA, windows=records), indent=2) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    actual = verify(args.build)
    evidence = HERE / "records.json"
    if args.write:
        evidence.write_text(actual)
    check(evidence.read_text() == actual, "record mismatch")
