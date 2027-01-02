#!/usr/bin/env python3
"""RE-005 #3907. Place and compare complete #115 Alloy decoder bodies, offline."""
import argparse
import copy
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as elf  # noqa: E402
from byte_progress import digest, require  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PAIR = 0x298F160
ALTERNATE = 0x4F01AF0
WORD = 0x2A00700
VERSIONS = {"ruint": "1.20.0", "alloy-consensus": "2.1.1"}
FIELDS = 0x142F360
VRS_TEXT = b"invalid bool value, must be 0 or 1"
# VA: (EIP, decode_fields GOT slot, its RELATIVE addend, drop glue, pair call)
READERS = {
    0x2986C90: (7702, 0x64DF8A0, 0x1427E80, 0x29F0920, 0x2986EFD),
    0x2987130: (1559, 0x64DF908, 0x142D0C0, 0x29F0740, 0x298737D),
    0x29875E0: (4844, 0x64DF8F0, 0x142A8B0, 0x29F0860, 0x29877F5),
    0x2987A00: (2930, 0x64DF928, FIELDS, 0x29F07D0, 0x2987C3D),
}
# Two previous registrations serve as controls only.
NEW = (PAIR, 0x2987130, 0x29875E0, 0x2987A00, FIELDS)
LENGTHS = {PAIR: 706, ALTERNATE: 715, WORD: 681, FIELDS: 1850, 0x2986C90: 1184,
           0x2987130: 1196, 0x29875E0: 1046, 0x2987A00: 1166}
# (ELF relocation kind, symbol fragment, destination or GOT address, optional pointee)
CODE = {
    "memcpy": (9, "memcpy", 0x64DF508, None),
    "word": (4, "ruint..Uint", WORD, None),
    "alt_word": (4, "ruint..Uint", 0x4FB3340, None),
    "pair": (4, "alloy_primitives9signature3sig9Signature14decode_rlp_vrs", PAIR, None),
    "drop_items": (4, "alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop", 0x2329250, None),
    "free": (9, "_rjem_sdallocx", 0x64DF4A0, 0x635DE30),
    "add": (9, "24panic_const_add_overflow", 0x64DF520, 0x1681DA0),
    "sub": (9, "24panic_const_sub_overflow", 0x64DF848, 0x1681E40),
    "cleanup": (9, "16panic_in_cleanup", 0x64DF4C0, 0x1680CAB),
    "resume": (4, "_Unwind_Resume", 0x63F0A50, None),
    "u64": (4, "u64$u20$as$u20$alloy_rlp..decode..Decodable", 0x1430770, None),
    "kind": (9, "alloy_primitives..common..TxKind", 0x64DF910, 0x14503B0),
    "bytes": (4, "alloy_primitives..bytes_..Bytes", 0x14304B0, None),
    "list": (4, "alloc..vec..Vec$LT$T$GT$$u20$as$u20$alloy_rlp..decode..Decodable", 0x1430990, None),
}
# The ruint Locations occur twice, once for each code generation unit.
LOCATIONS = {
    "word_sub": (0x6444128, "ruint", "src/bytes.rs", 257, 13),
    "word_add": (0x6444140, "ruint", "src/bytes.rs", 259, 13),
    "fields_sub": (0x63F4A10, "ruint", "src/bytes.rs", 257, 13),
    "fields_add": (0x63F4A28, "ruint", "src/bytes.rs", 259, 13),
    "list_add": (0x6443678, "alloy-consensus", "src/transaction/rlp.rs", 160, 12),
    "list_sub": (0x6443690, "alloy-consensus", "src/transaction/rlp.rs", 163, 22),
}
# Ordered compiler operands. No byte from the captured instruction stream
# is used to construct a displacement.
PLAN = {
    PAIR: "word word memcpy diagnostic",
    ALTERNATE: "alt_word alt_word memcpy diagnostic",
    WORD: "memcpy word_sub sub word_add add",
    FIELDS: "u64 u64 memcpy u64 kind memcpy bytes list memcpy fields_sub sub fields_add add resume cleanup",
    0x2986C90: "memcpy fields pair drop list_add add list_sub sub drop resume cleanup",
    0x2987130: "memcpy fields pair drop_items free list_add add list_sub sub drop resume cleanup",
    0x29875E0: "memcpy fields memcpy pair memcpy drop list_add add list_sub sub drop resume cleanup",
    0x2987A00: "memcpy fields pair drop_items free list_add add list_sub sub drop resume cleanup",
}


def imports(image):
    """Check the actual dynamic relocations and the PLT jump, including addends."""
    syms = list(image._symtab(".dynsym", ".dynstr"))
    for section, slot, kind, name in [(".rela.dyn", 0x64DF508, 6, "memcpy"),
                                      (".rela.plt", 0x64EE178, 7, "_Unwind_Resume")]:
        s = image.secs[section]
        table = image.data[s["offset"]:s["offset"] + s["size"]]
        _hits = [i for addr, i, add in struct.iter_unpack("<QQq", table) if addr == slot and add == 0]
        require(len(_hits) == 1, f"expected one {name} relocation in {section}, got {len(_hits)}")
        info = _hits[0]
        require(info & 0xffffffff == kind and syms[info >> 32][0] == name, "dynamic import")
    at = image._offset(".plt", 0x63F0A50)
    op, disp = struct.unpack_from("<2si", image.data, at)
    require(op == b"\xff\x25" and 0x63F0A56 + disp == 0x64EE178, "resume PLT")


def location(image, obj, section, role):
    dest, crate, path, line, column = LOCATIONS[role]
    # The local compiler uses a path in Cargo's registry. Compare exactly
    # from the crate name down without publishing the build machine's prefix.
    record = obj.section(section)
    require(len(record) == 24, "compiler Location size")
    zero, length, row, col = struct.unpack("<QQII", record)
    require((zero, row, col) == (0, line, column), "compiler Location coordinates")
    (off, (kind, symbol, add)), = obj.relocations(section).items()
    require((off, kind) == (0, 1), "compiler Location path relocation")
    _, _, parent, pos, _ = obj.syms[symbol]
    start = pos + add
    data = obj.section(parent)
    require(0 <= start < start + length <= len(data), "compiler Location path extent")
    source = data[start:start + length].decode().replace("\\", "/")
    require(source.endswith(f"/{crate}-{VERSIONS[crate]}/{path}"), "compiler Location path")
    addr = image._offset(".data.rel.ro", dest)
    _, n, row, col = struct.unpack_from("<QQII", image.data, addr)
    at = image._offset(".rodata", int(image.slots[dest], 16))
    require((row, col) == (line, column) and
            image.data[at:at + n].endswith(f"/{crate}/{path}".encode()), "target Location")
    return dest, f"{crate}/{path}:{line}:{column}"


def binding(image, obj, va, role, kind, symbol):
    name = obj.symbol(symbol)
    if role == "diagnostic" or role in LOCATIONS:
        _, _, section, offset, _ = obj.syms[symbol]
        require(kind == 2 and offset == 0, "data relocation")
        if role == "diagnostic":
            dest = 0x9199E2 if va == ALTERNATE else 0x602150
            start = image._offset(".rodata", dest)
            require(obj.section(section) == VRS_TEXT == image.data[start:start + len(VRS_TEXT)],
                    "boolean diagnostic")
            return dest, VRS_TEXT.decode()
        return location(image, obj, section, role)
    if role in ("fields", "drop"):
        eip, slot, callee, drop, _ = READERS[va]
        require(f"eip{eip}..TxEip{eip}" in name, "typed reader")
        spec = ((9, "17rlp_decode_fields", slot, callee) if role == "fields"
                else (4, "drop_in_place", drop, None))
    else:
        spec = CODE[role]
    expected_kind, fragment, dest, pointee = spec
    matched = name == fragment if role in {"free", "memcpy", "resume"} else fragment in name
    require(kind == expected_kind and matched, "code relocation identity")
    if pointee is not None:
        require(image.slots.get(dest) == hex(pointee), "GOT pointee")
    if role != "memcpy" and role != "resume":
        require((pointee or dest) in image.fdes, "callee entry")
    return dest, name


def compare(image, va, obj, section):
    raw = obj.section(section)
    want = image.frame(va)
    have = obj.frame(section, 0)
    require(len(raw) == LENGTHS[va] == want["range"], "function extent")
    require(have is not None and not elf.differences(have, want), "unwind record")
    fields = obj.relocations(section)
    plan = PLAN[va].split()
    require(len(fields) == len(plan) and obj.rela[section][5] == 24 * len(plan),
            "relocation count")
    linked, edges = bytearray(raw), []
    for role, (offset, (kind, symbol, addend)) in zip(plan, sorted(fields.items())):
        require(addend == -4 and raw[offset:offset + 4] == bytes(4), "relocation addend or field")
        dest, ref = binding(image, obj, va, role, kind, symbol)
        if role == "pair":
            require(va + offset - 1 == READERS[va][-1], "pair call site")
        opcode = {2: b"\x48\x8d", 4: b"\xe8", 9: b"\xff\x15"}[kind]
        if kind == 2:
            require(raw[offset - 3:offset - 1] in (opcode, b"\x4c\x8d"), "LEA site")
        else:
            require(raw[offset - len(opcode):offset] == opcode, "call site")
        struct.pack_into("<i", linked, offset, dest + addend - va - offset)
        edges.append([offset, kind, addend, role, hex(dest), ref])
    target = image.body(va, len(raw))
    require(linked == target, f"placed bytes at {va:#x}")
    return bytes(linked), {
        "start": hex(va), "end": hex(va + len(raw)), "fde": hex(want["fde"]),
        "cie": hex(want["cie_va"]), "cfa": have["cfa"].hex(),
        "personality": have["personality"], "lsda": have["sites"],
        "object_sha256": digest(raw), "object_hex": raw.hex(),
        "placed_sha256": digest(linked), "relocations": edges,
        "raw_equal": sum(x == y for x, y in zip(raw, target)),
        "outside_relocations": len(raw) - 4 * len(fields), "placed_equal": len(raw),
    }


def functions(deps):
    """Only complete compiler text sections, at offset zero. Reject ambiguous hits."""
    out = {}
    for prefix, patterns in [
        ("rlp_pair", [(PAIR, "8rlp_pair4read17"), (WORD, "ruint..Uint")]),
        ("rlp_read", [(FIELDS, "rlp_decode_fields17"), (ALTERNATE, "14decode_rlp_vrs17"),
                      *((a, "17rlp_decode_signed17") for a in READERS)]),
    ]:
        for path in sorted(deps.glob(prefix + "-*.rcgu.o")):
            if not (f".{prefix}." in path.name or
                    (prefix == "rlp_read" and ".alloy_consensus." in path.name)):
                continue
            data = path.read_bytes()
            if not data.startswith(b"\x7fELF"):
                continue
            obj = elf.Object(data)
            for names, section, offset, size in obj.functions():
                for va, fragment in patterns:
                    if size == LENGTHS[va] and any(fragment in name for name in names):
                        require(not offset and va not in out, f"ambiguous compiler body for {va:#x}")
                        out[va] = obj, section
    require(set(out) == set(LENGTHS), f"missing compiler bodies: {sorted(map(hex, LENGTHS.keys() - out.keys()))}")
    return out


def inspect(image, candidates):
    imports(image)
    rows, blob = [], bytearray()
    # The transaction probe emits the 715-byte specialization. Keep it as
    # a separate control. Never cut it down to the 706-byte comparison.
    local, sec = candidates[ALTERNATE]
    variants = {name for names, i, _, _ in local.functions() if i == sec for name in names}
    for va in (*NEW, WORD, 0x2986C90, ALTERNATE):
        obj, section = candidates[va]
        linked, row = compare(image, va, obj, section)
        if va in READERS:
            ref, = [field[5] for field in row["relocations"] if field[3] == "pair"]
            require(ref in variants, "local VRS specialization")
        if va in NEW:
            row["offset"] = len(blob)
            blob.extend(linked)
        rows.append(row)
    return bytes(blob), {
        "target_sha256": SHA, "new_windows": len(NEW), "new_bytes": len(blob),
        "relocations": "offset, ELF kind, addend, role, linked VA, compiler referent",
        "records": rows,
    }


def build(out):
    """Save the post-ThinLTO objects for the two independent codegen contexts."""
    vectors = HERE.parent / "RE-005-node115-rlp-flag-pair/predictions.tsv"
    require(digest(vectors.read_bytes()) ==
            "d075d4d412435f2b2d88709dc6e337e0187d915e7a0aa06a41814bf008453083",
            "original prediction rows")
    env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(out))
    for name, units in (("rlp-read", 4), ("rlp-pair", 1)):
        subprocess.run(["cargo", "+1.95.0", "rustc", "--locked", "--offline", "--release",
                        "--bin", name, "--", "-Csave-temps", f"-Ccodegen-units={units}"],
                       cwd=HERE, env=env, check=True)
    subprocess.run([out / "release/rlp-pair"], cwd=out, check=True)
    subprocess.run(["cargo", "+1.95.0", "test", "--release", "--offline", "--locked",
                    "--bin", "rlp-read", "--", "--nocapture"], cwd=HERE, env=env, check=True)
    return functions(out / "release/deps")


def verify_record(report, recorded):
    """Compare a fresh build against the raw evidence from another host.

    Within one build inspect() uses the full symbol. Across builds allow a
    bijection of legacy rustc disambiguators only, preserving the entire path
    and which relocations share a referent. Never rewrite the saved record.
    """
    original = json.loads(recorded)
    replay = copy.deepcopy(report)
    forward, reverse = {}, {}
    legacy = re.compile(r"(_ZN[1-9][0-9]*[a-zA-Z_][a-zA-Z0-9_.$]*)17h[0-9a-f]{16}E")
    for old, new in zip(original["records"], replay["records"], strict=True):
        for prior, field in zip(old["relocations"], new["relocations"], strict=True):
            expected, actual = prior[5], field[5]
            stem = legacy.fullmatch(actual)
            if stem is None:
                continue
            other = legacy.fullmatch(expected)
            require(other and other[1] == stem[1], "Rust symbol path")
            require(forward.setdefault(actual, expected) == expected and
                    reverse.setdefault(expected, actual) == actual, "Rust symbol sharing")
            field[5] = expected
    require((json.dumps(replay, indent=2) + "\n").encode() == recorded, "records.json differs")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate placed.bin and records.json")
    parser.add_argument("--twice", action="store_true", help="compare two independent clean builds")
    args = parser.parse_args()
    require(elf.SHA256 == SHA, "wrong node release")
    print("RE-005 #3907, Linux x86-64 node #115", SHA, flush=True)
    image = elf.load_target()
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as directory:
        result = inspect(image, build(Path(directory) / "first"))
        if args.twice:
            require(inspect(image, build(Path(directory) / "second")) == result, "clean rebuild")
            print("Two clean builds agree")
    blob, report = result
    for row in report["records"]:
        size = row["placed_equal"]
        print(row["start"], "new" if "offset" in row else "control",
              f"raw {row['raw_equal']}/{size}, {len(row['relocations'])} relocations, "
              f"placed {size}/{size}, unwind equal")
    for name, content in (("placed.bin", blob),
                          ("records.json", (json.dumps(report, indent=2) + "\n").encode())):
        if args.write:
            (HERE / name).write_bytes(content)
        recorded = (HERE / name).read_bytes()
        if name == "records.json":
            verify_record(report, recorded)
        else:
            require(recorded == content, f"rebuild differs: {name}")
        print(digest(recorded), name)


if __name__ == "__main__":
    main()
