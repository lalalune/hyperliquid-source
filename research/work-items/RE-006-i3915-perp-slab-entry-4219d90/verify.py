#!/usr/bin/env python3
"""Verify the clean-room unlinked Perp slab JSON Entry<BookOrder> reader against node #115."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
from unwind_compare_115 import Object, cause, differences, load_target, require, same_code
import unwind_registry as ur

VA, SIZE = 0x4219D90, 939
SPOT_VA, SPOT_SIZE = 0x4219A10, 893
CALLER_VA, CALLER_SIZE, CALLER_CALL_OFF = 0x38A5F50, 527, 0xA3
TRIPLE = "x86_64-unknown-linux-gnu"
BODY, DOC = HERE / "bodies.bin", HERE / "records.json"
LABELS = (
    "p prev_key n next_key i is_position_tpsl r resting_sz O orig_sz "
    "P priority_rate u user t tif c core o oid"
).split()

# (offset): (elf_reloc_kind, symbol_fragment, node115_target_va, target_section)
SITES = {
    116: (4, "10peek_error", 0x3EF1A90, ".text"),
    137: (4, "17UnitVariantAccess", 0x3FBA4A0, ".text"),
    168: (2, "anon.", 0x647DD78, ".data.rel.ro"),
    175: (2, "anon.", 0x647B348, ".data.rel.ro"),
    189: (9, "12invalid_type", 0x64E0900, ".got"),
    253: (4, "13VariantAccess", 0x3F7E8C0, ".text"),
    346: (4, "20newtype_variant_seed", 0x3EF3110, ".text"),
    502: (4, "7StrReadE5error", 0x3EF3450, ".text"),
    533: (4, "13drop_in_place", 0x4234100, ".text"),
    545: (2, "anon.", 0x7D28FA, ".rodata"),
    552: (2, "anon.", 0x648BE80, ".data.rel.ro"),
    576: (4, "18deserialize_struct", 0x4025960, ".text"),
    668: (9, "memcpy", 0x64DF508, ".got"),
    730: (9, "memcpy", 0x64DF508, ".got"),
    808: (4, "7StrReadE5error", 0x3EF3450, ".text"),
    820: (2, "rel.ro.", 0x6484240, ".data.rel.ro"),
    826: (9, "24panic_const_add_overflow", 0x64DF520, ".got"),
    833: (2, "rel.ro.", 0x6484F40, ".data.rel.ro"),
    839: (9, "24panic_const_sub_overflow", 0x64DF848, ".got"),
    846: (2, "rel.ro.", 0x6484F40, ".data.rel.ro"),
    852: (9, "24panic_const_add_overflow", 0x64DF520, ".got"),
    861: (2, "rel.ro.", 0x6484240, ".data.rel.ro"),
    867: (9, "24panic_const_add_overflow", 0x64DF520, ".got"),
    909: (4, "13drop_in_place", 0x42327B0, ".text"),
    921: (4, "13drop_in_place", 0x4234100, ".text"),
    929: (4, "_Unwind_Resume", 0x63F0A50, ".plt"),
    935: (9, "16panic_in_cleanup", 0x64DF4C0, ".got"),
}
FIELDS = tuple((p, 4) for p in SITES)
SLOTS = {
    0x64E0900: 0x5C54BD0,
    0x64DF520: 0x1681DA0,
    0x64DF848: 0x1681E40,
    0x64DF4C0: 0x1680CAB,
    0x647B360: 0x5C4F180,
}


def sec_data(image, section, address, n):
    at = image._offset(section, address)
    return image.data[at : at + n]


def relative(code, p, va=VA):
    return va + p + 4 + struct.unpack_from("<i", code, p)[0]


def verify_section(image, section, va):
    off = image._offset(section, va)
    s = image.secs[section]
    require(s["offset"] <= off < s["offset"] + s["size"], f"{hex(va)} outside {section}")


def context(image):
    fde = image.fdes[VA]
    require(fde["end"] == VA + SIZE and fde["lsda"] == 0x332B90, "target FDE/LSDA")
    caller_code = image.body(CALLER_VA, CALLER_SIZE)
    require(
        image.fdes[CALLER_VA]["end"] == CALLER_VA + CALLER_SIZE
        and caller_code[CALLER_CALL_OFF] == 0xE8
        and relative(caller_code, CALLER_CALL_OFF + 1, CALLER_VA) == VA,
        "Perp VecVisitor call site",
    )
    for slot, dest in SLOTS.items():
        require(image.slots[slot] == hex(dest) and dest in image.fdes, f"slot {hex(slot)}")
    syms = list(image._symtab(".dynsym", ".dynstr"))
    plt = sec_data(image, ".plt", 0x63F0A50, 6)
    require(plt[:2] == b"\xff%" and relative(plt, 2, 0x63F0A50) == 0x64EE178, "unwind PLT")
    for section, slot, symbol, kind in (
        (".rela.dyn", 0x64DF508, "memcpy", 6),
        (".rela.plt", 0x64EE178, "_Unwind_Resume", 7),
    ):
        s = image.secs[section]
        table = image.data[s["offset"] : s["offset"] + s["size"]]
        (item,) = [
            (syms[info >> 32][0], info & 0xFFFFFFFF, add)
            for at, info, add in struct.iter_unpack("<QQq", table)
            if at == slot
        ]
        require(item == (symbol, kind, 0), symbol)
    require(sec_data(image, ".rodata", 0x7D28FA, 9) == b"BookOrder", "struct name")
    for i, label in enumerate(LABELS + ["newtype variant"]):
        slot = 0x648BE80 + 16 * i if i < 20 else 0x647DD78
        pointer = int(image.slots[slot], 16)
        require(
            sec_data(image, ".data.rel.ro", slot, 16) == struct.pack("<QQ", 0, len(label))
            and sec_data(image, ".rodata", pointer, len(label)) == label.encode(),
            label,
        )
    require(
        sec_data(image, ".data.rel.ro", 0x647B348, 32) == struct.pack("<4Q", 0, 16, 8, 0),
        "Expected vtable",
    )
    for slot, fname, line, col in (
        (0x6484240, "read.rs", 570, 9),
        (0x6484F40, "de.rs", 1882, 17),
    ):
        pointer = int(image.slots[slot], 16)
        path = ("/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/" + fname).encode()
        require(
            sec_data(image, ".data.rel.ro", slot, 24)
            == struct.pack("<QQII", 0, len(path), line, col)
            and sec_data(image, ".rodata", pointer, len(path)) == path,
            fname,
        )
    print(f"Caller 0x{CALLER_VA + CALLER_CALL_OFF:x} -> 0x{VA:x}, BookOrder 0x4025960, drop 0x4234100, and all 20 field names verified")


def compiled_constants(objects, owner, sec):
    defs = {}
    for obj in objects:
        for ix, (_, _, sh, start, size) in enumerate(obj.syms):
            if sh and size and sh < len(obj.sh):
                defs.setdefault(obj.symbol(ix), []).append((obj, sh, start, size))

    def locate(obj, ix):
        _, _, sh, start, size = obj.syms[ix]
        if not sh:
            (obj, sh, start, size), = defs[obj.symbol(ix)]
        return obj, sh, obj.section(sh)[start : start + size if size else None]

    for p in (168, 175, 545, 552, 820, 833, 846, 861):
        obj, sh, raw = locate(owner, owner.relocations(sec)[p][1])
        refs = obj.relocations(sh)
        if p == 545:
            require(raw == b"BookOrder" and not refs, "compiled struct name")
            continue
        if p == 175:
            require(raw == struct.pack("<4Q", 0, 16, 8, 0) and list(refs) == [24], "compiled vtable")
            kind, symbol, add = refs[24]
            require((kind, add) == (1, 0) and "8Expected3fmt" in obj.symbol(symbol), "Expected::fmt")
            continue
        if p in (552, 168):
            labels = LABELS if p == 552 else ["newtype variant"]
            require(
                len(raw) == 16 * len(labels) and sorted(refs) == list(range(0, len(raw), 16)),
                "compiled string table",
            )
            for i, label in enumerate(labels):
                kind, symbol, add = refs[16 * i]
                pointer, n = struct.unpack_from("<QQ", raw, 16 * i)
                text = locate(obj, symbol)[2]
                require(
                    (kind, pointer, n) == (1, 0, len(label)) and text[add : add + n] == label.encode(),
                    label,
                )
            continue
        require(list(refs) == [0], "compiled source location")
        kind, symbol, add = refs[0]
        zero, n, line, col = struct.unpack("<QQII", raw)
        path = locate(obj, symbol)[2][add : add + n]
        suffix, y, x = ("read.rs", 597, 9) if p in (820, 861) else ("de.rs", 1882, 17)
        require(
            (kind, zero, line, col) == (1, 0, y, x)
            and path.endswith(("/serde_json-1.0.154/src/" + suffix).encode()),
            suffix,
        )


def dependencies(root):
    for fname in ("entry.rs", "Cargo.lock"):
        shutil.copyfile(HERE / fname, root / fname)
    manifest = (HERE / "Cargo.toml").read_text()
    (root / "Cargo.toml").write_text(manifest.replace("../../../src/", str(ROOT / "src") + "/"))
    env = dict(
        os.environ,
        CARGO_HOME=str(root / "home"),
        CARGO_TARGET_DIR=str(root / "target"),
        RUSTFLAGS="-Clinker=/usr/bin/true -Csymbol-mangling-version=v0 -Aunexpected_cfgs",
    )
    subprocess.run(
        ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE],
        cwd=root,
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    require(not (root / "home/registry").exists(), "unexpected Cargo registry access")
    deps = root / "target" / TRIPLE / "release/deps"
    args = [
        "rustc", "+1.95.0", "--edition=2021", "--target", TRIPLE,
        "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
        "-Ldependency=" + str(deps),
        "-Ldependency=" + str(root / "target/release/deps"),
        "-Awarnings",
    ]
    for dep in ("serde", "serde_core", "serde_json"):
        (lib,) = deps.glob(f"lib{dep}-*.rlib")
        args += ["--extern", f"{dep}={lib}"]
    return args


def build(image, root, args, control=""):
    out = root / (control or "normal")
    out.mkdir()
    extra = ["--cfg", control] if control else []
    subprocess.run(
        args + [
            "--crate-name=opt3", "--out-dir", str(out), "--emit=obj", "--crate-type=cdylib",
            "entry.rs", "-Ccodegen-units=16", "-Clto=thin", "-Csave-temps", *extra,
        ],
        cwd=root,
        check=True,
    )
    objects = [Object(p.read_bytes()) for p in sorted(out.glob("opt3.opt3.*.rcgu.o"))]
    key = "16deserialize_enum" if control == "export_single" else "11deserializeQ"
    (owner, sec, offset, n, sym_name), = [
        (obj, sec, offset, n, next(nm for nm in names if all(part in nm for part in ("5Entry", "9BookOrder", key, "7StrRead"))))
        for obj in objects
        for names, sec, offset, n in obj.functions()
        if any(
            all(part in name for part in ("5Entry", "9BookOrder", key, "7StrRead"))
            for name in names
        )
    ]
    code, fields = owner.body(sec, offset, n)
    if control:
        require(not same_code(code, fields, image.body(VA, SIZE)), f"control {control} unexpectedly matched")
        print(f"NEGATIVE {control} {n} bytes, rejected")
        return None
    require((offset, n, fields) == (0, SIZE, FIELDS), "compiled extent and RELA fields")
    left_frame = owner.frame(sec, offset)
    node_frame = image.frame(VA)
    diffs = differences(left_frame, node_frame)
    status = cause(left_frame, node_frame)
    require(diffs == [] and status == "equal", f"unwind {status} diffs={diffs}")
    for p, (kind, symbol, add) in owner.relocations(sec).items():
        k, fragment, _, _ = SITES[p]
        require((kind, add) == (k, -4) and fragment in owner.symbol(symbol), f"ELF field {p}")
    compiled_constants(objects, owner, sec)
    fde_b, lsda_b = ur.frame_sizes(node_frame)
    uw_digest = ur.frame_digest(node_frame)
    print(f"Unwind equal ({uw_digest}, FDE={fde_b} B, LSDA={lsda_b} B), compiled field table and location records checked")
    return code, status, sym_name, uw_digest, fde_b, lsda_b


def make_record(image, code, target, sym_name=None, unwind_status="equal"):
    require(len(code) == SIZE and same_code(code, FIELDS, target), "non-relocation difference")
    rows = []
    for p, (kind, symbol, dest, section) in SITES.items():
        require(code[p : p + 4] == bytes(4), f"relocation slot {p} is not unlinked zero")
        require(relative(target, p) == dest, f"destination mismatch at {p}")
        verify_section(image, section, dest)
        if kind == 4 and p != 929:
            require(dest in image.fdes, f"callee FDE missing for {hex(dest)}")
        rows.append(
            dict(
                offset=p,
                width=4,
                kind=kind,
                addend=-4,
                symbol=symbol,
                target_va=dest,
                section=section,
                classification="target_observed_unlinked",
            )
        )
    fde = image.fdes[VA]
    node_frame = image.frame(VA)
    fde_b, lsda_b = ur.frame_sizes(node_frame)
    uw_digest = ur.frame_digest(node_frame)
    if sym_name is None and DOC.is_file():
        sym_name = json.loads(DOC.read_bytes()).get("symbol")
    unwind_obj = dict(
        result=unwind_status,
        record=uw_digest,
        fde_bytes=fde_b,
        lsda_bytes=lsda_b,
        evidence=f"research/work-items/{HERE.name}/records.json",
        **({"symbol": sym_name} if sym_name else {}),
    )
    ur.validate_unwind_record(unwind_obj, VA, image)
    item = dict(
        start=VA,
        end=VA + SIZE,
        source_offset=0,
        source_length=SIZE,
        bytes=SIZE,
        source_body_sha256=sha256(code).hexdigest(),
        target_body_sha256=sha256(target).hexdigest(),
        raw_equal_bytes=sum(a == b for a, b in zip(code, target)),
        non_relocation_bytes=SIZE - 4 * len(rows),
        unwind_status=unwind_status,
        unwind=unwind_obj,
        lsda_va=fde["lsda"],
        relocations=rows,
    )
    return dict(
        records=[item],
        rustc="1.95.0",
        target=TRIPLE,
        symbol=sym_name,
        flags=["-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin", "-Csymbol-mangling-version=v0"],
        caller_va=CALLER_VA,
        caller_site=CALLER_VA + CALLER_CALL_OFF,
        field_names=LABELS,
    )


def run_self_tests(image, code, target):
    # 1. Single-bit flips in non-relocation bytes
    for p in (0, 24, 84, 279, 489, 641, 760, 915):
        altered = bytearray(code)
        altered[p] ^= 1
        require(not same_code(altered, FIELDS, target), f"bit control at {p} accepted")
    # 2. Single-bit flips in every relocation displacement
    for p in SITES:
        altered = bytearray(target)
        altered[p] ^= 1
        try:
            make_record(image, code, altered)
        except ValueError:
            continue
        raise ValueError(f"changed displacement at {p} accepted")
    # 3. Non-zero bytes inside an unlinked relocation slot
    patched = bytearray(code)
    patched[116] = 1
    try:
        make_record(image, bytes(patched), target)
    except ValueError:
        pass
    else:
        raise ValueError("non-zero RELA slot accepted")
    # 4. Shortened and extended body extents
    require(not same_code(code[:-1], FIELDS, target), "shortened body accepted")
    require(not same_code(code + b"\x90", FIELDS, target), "extended body accepted")
    # 5. Opposite-market Spot twin rejection (0x4219a10, 893 B)
    spot_target = image.body(SPOT_VA, SPOT_SIZE)
    require(not same_code(code, FIELDS, spot_target), "opposite-market Spot body accepted")
    # 6. Corrupted unwind digest / FDE size / LSDA size
    saved_uw = json.loads(DOC.read_bytes())["records"][0]["unwind"]
    for bad in (
        {**saved_uw, "record": "0000000000000000"},
        {**saved_uw, "fde_bytes": saved_uw["fde_bytes"] + 4},
        {**saved_uw, "lsda_bytes": saved_uw["lsda_bytes"] - 1},
    ):
        try:
            ur.validate_unwind_record(bad, VA, image)
        except ValueError:
            continue
        raise ValueError(f"corrupted unwind accepted: {bad}")
    print("8 non-relocation bit flips, 27 displacement flips, 1 patched-slot, 2 extent, 1 opposite-market, and 3 unwind controls rejected")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="Write bodies.bin and records.json from dual clean builds")
    parser.add_argument("--rebuild", action="store_true", help="Perform dual clean offline rebuilds and source controls")
    parser.add_argument("--check", action="store_true", help="Verify saved bodies.bin and records.json against node #115")
    parser.add_argument("--self-test", action="store_true", help="Run negative corruption controls")
    args = parser.parse_args()

    image = load_target()
    context(image)
    target = image.body(VA, SIZE)

    if args.write or args.rebuild:
        built_codes = []
        for i in range(2):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                opts = dependencies(root)
                code, status, sym_name, _, _, _ = build(image, root, opts)
                built_codes.append(code)
                doc = make_record(image, code, target, sym_name=sym_name, unwind_status=status)
                if i == 0 and args.write:
                    DOC.write_text(json.dumps(doc, indent=2) + "\n")
                    BODY.write_bytes(code)
                require(doc == json.loads(DOC.read_bytes()) and code == BODY.read_bytes(), f"rebuild pass {i + 1} differs")
                print(f"Offline clean build pass {i + 1} matches saved record")
                if i == 1:
                    for ctrl in ("no_book_order_drop", "no_error_drop", "export_single", "narrow"):
                        build(image, root, opts, ctrl)
        require(built_codes[0] == built_codes[1], "dual clean builds not byte-identical")
        print("Dual clean offline builds identical (pass A == pass B)")

    code = BODY.read_bytes()
    require(make_record(image, code, target) == json.loads(DOC.read_bytes()), "saved record differs")
    if args.self_test or not (args.write or args.rebuild or args.check):
        run_self_tests(image, code, target)
    print(f"{SIZE} bytes, {SIZE - 4 * len(SITES)} non-relocation bytes equal ({sum(a == b for a, b in zip(code, target))}/{SIZE} raw-equal)")


if __name__ == "__main__":
    main()
