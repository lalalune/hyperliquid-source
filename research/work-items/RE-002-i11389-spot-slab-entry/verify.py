"""Compare the complete unlinked JSON Entry<BookOrder> reader with node #115."""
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
ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
from unwind_compare_115 import Object, cause, load_target, require, same_code

VA, SIZE = 0x4219A10, 893
TRIPLE = "x86_64-unknown-linux-gnu"
BODY, DOC = HERE / "bodies.bin", HERE / "records.json"
LABELS = "p prev_key n next_key i is_position_tpsl r resting_sz O orig_sz P priority_rate u user t tif c core o oid".split()
# Offset of the operand, ELF relocation kind, symbol fragment, node destination.
SITES = {
    106: (4, "10peek_error", 0x3EF1A90),
    125: (4, "17UnitVariantAccess", 0x3FBA4A0),
    210: (4, "13VariantAccess", 0x3F7E8C0),
    275: (4, "20newtype_variant_seed", 0x3EF3110),
    323: (2, "anon.", 0x7D28FA),
    330: (2, "anon.", 0x648BE80),
    351: (4, "18deserialize_struct", 0x409A820),
    494: (9, "memcpy", 0x64DF508),
    610: (4, "7StrReadE5error", 0x3EF3450),
    634: (4, "13drop_in_place", 0x4230FF0),
    679: (9, "memcpy", 0x64DF508),
    698: (2, "anon.", 0x647DD78),
    705: (2, "anon.", 0x647B348),
    716: (9, "12invalid_type", 0x64E0900),
    768: (4, "7StrReadE5error", 0x3EF3450),
    780: (2, "rel.ro.", 0x6484240),
    786: (9, "24panic_const_add_overflow", 0x64DF520),
    793: (2, "rel.ro.", 0x6484F40),
    799: (9, "24panic_const_sub_overflow", 0x64DF848),
    806: (2, "rel.ro.", 0x6484F40),
    812: (9, "24panic_const_add_overflow", 0x64DF520),
    821: (2, "rel.ro.", 0x6484240),
    827: (9, "24panic_const_add_overflow", 0x64DF520),
    860: (4, "13drop_in_place", 0x4230FF0),
    868: (4, "_Unwind_Resume", 0x63F0A50),
    881: (4, "13drop_in_place", 0x42327B0),
    889: (9, "16panic_in_cleanup", 0x64DF4C0),
}
FIELDS = tuple((p, 4) for p in SITES)
SLOTS = {0x64E0900: 0x5C54BD0, 0x64DF520: 0x1681DA0, 0x64DF848: 0x1681E40,
         0x64DF4C0: 0x1680CAB, 0x647B360: 0x5C4F180}


def data(image, section, address, n):
    if n < 0:
        raise ValueError('negative byte count')
    at = image._offset(section, address)
    return image.data[at:at+n]


def relative(code, p, va=VA):
    return va + p + 4 + struct.unpack_from("<i", code, p)[0]


def context(image):
    require(image.fdes[VA]["end"] == VA + SIZE, "target extent")
    caller = 0x38A1F30
    code = image.body(caller, 527)
    require(image.fdes[caller]["end"] == caller + 527 and code[0xa3] == 232
            and relative(code, 0xa4, caller) == VA, "VecVisitor call")
    for slot, dest in SLOTS.items():
        require(image.slots[slot] == hex(dest) and dest in image.fdes, "slot destination")
    syms = list(image._symtab(".dynsym", ".dynstr"))
    plt = data(image, ".plt", 0x63F0A50, 6)
    require(plt[:2] == b"\xff%" and relative(plt, 2, 0x63F0A50) == 0x64EE178, "unwind PLT")
    for section, slot, symbol, kind in ((".rela.dyn", 0x64DF508, "memcpy", 6),
                                         (".rela.plt", 0x64EE178, "_Unwind_Resume", 7)):
        s = image.secs[section]
        table = image.data[s["offset"]:s["offset"] + s["size"]]
        item, = [(syms[info >> 32][0], info & 0xffffffff, add)
                 for at, info, add in struct.iter_unpack("<QQq", table) if at == slot]
        require(item == (symbol, kind, 0), symbol)
    require(data(image, ".rodata", 0x7D28FA, 9) == b"BookOrder", "struct name")
    for i, label in enumerate(LABELS + ["newtype variant"]):
        slot = 0x648BE80 + 16*i if i < 20 else 0x647DD78
        pointer = int(image.slots[slot], 16)
        require(data(image, ".data.rel.ro", slot, 16) == struct.pack("<QQ", 0, len(label))
                and data(image, ".rodata", pointer, len(label)) == label.encode(), label)
    require(data(image, ".data.rel.ro", 0x647B348, 32) == struct.pack("<4Q", 0, 16, 8, 0), "Expected vtable")
    for slot, file, line, col in [(0x6484240, "read.rs", 570, 9), (0x6484F40, "de.rs", 1882, 17)]:
        pointer = int(image.slots[slot], 16)
        path = ("/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/" + file).encode()
        require(data(image, ".data.rel.ro", slot, 24) == struct.pack("<QQII", 0, len(path), line, col)
                and data(image, ".rodata", pointer, len(path)) == path, file)
    print("Caller 0x38a1fd3 and all 20 field names verified")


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
        return obj, sh, obj.section(sh)[start:start+size if size else None]

    for p in (323, 330, 698, 705, 780, 793, 806, 821):
        obj, sh, raw = locate(owner, owner.relocations(sec)[p][1])
        refs = obj.relocations(sh)
        if p == 323:
            require(raw == b"BookOrder" and not refs, "compiled name")
            continue
        if p == 705:
            require(raw == struct.pack("<4Q", 0, 16, 8, 0) and list(refs) == [24], "compiled vtable")
            kind, symbol, add = refs[24]
            require((kind, add) == (1, 0) and "8Expected3fmt" in obj.symbol(symbol), "Expected::fmt")
            continue
        if p in (330, 698):
            labels = LABELS if p == 330 else ["newtype variant"]
            require(len(raw) == 16*len(labels) and sorted(refs) == list(range(0, len(raw), 16)), "string table")
            for i, label in enumerate(labels):
                kind, symbol, add = refs[16*i]
                pointer, n = struct.unpack_from("<QQ", raw, 16*i)
                text = locate(obj, symbol)[2]
                require((kind, pointer, n) == (1, 0, len(label)) and text[add:add+n] == label.encode(), label)
            continue
        require(list(refs) == [0], "source pointer")
        kind, symbol, add = refs[0]
        zero, n, line, col = struct.unpack("<QQII", raw)
        path = locate(obj, symbol)[2][add:add+n]
        suffix, y, x = (("read.rs", 597, 9) if p in (780, 821) else ("de.rs", 1882, 17))
        require((kind, zero, line, col) == (1, 0, y, x)
                and path.endswith(("/serde_json-1.0.154/src/" + suffix).encode()), suffix)


def dependencies(root):
    for f in ("entry.rs", "Cargo.lock"):
        shutil.copyfile(HERE / f, root / f)
    manifest = (HERE / "Cargo.toml").read_text()
    (root / "Cargo.toml").write_text(manifest.replace("../../../src/", str(ROOT / "src") + "/"))
    env = dict(os.environ, CARGO_HOME=str(root / "home"), CARGO_TARGET_DIR=str(root / "target"),
               RUSTFLAGS="-Clinker=/usr/bin/true -Csymbol-mangling-version=v0 -Aunexpected_cfgs")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE],
                   cwd=root, env=env, check=True)
    require(not (root / "home/registry").exists(), "registry used")
    deps = root / "target" / TRIPLE / "release/deps"
    args = ["rustc", "+1.95.0", "--edition=2021", "--target", TRIPLE, "-Copt-level=3",
            "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0", "-Ldependency=" + str(deps),
            "-Ldependency=" + str(root / "target/release/deps"), "-Awarnings"]
    for dep in ("serde", "serde_json", "rmp_serde"):
        lib, = deps.glob(f"lib{dep}-*.rlib")
        args += ["--extern", f"{dep}={lib}"]
    return args


def build(image, root, args, control=""):
    out = root / (control or "normal")
    out.mkdir()
    extra = ["--cfg", control] if control else []
    subprocess.run(args + ["--crate-name=opt3", "--out-dir", str(out), "--emit=obj", "--crate-type=cdylib",
                           "entry.rs", "-Ccodegen-units=16", "-Clto=thin", "-Csave-temps",
                           "-Cllvm-args=-import-instr-limit=100", *extra], cwd=root, check=True)
    objects = [Object(p.read_bytes()) for p in sorted(out.glob("opt3.opt3.*.rcgu.o"))]
    key = "16deserialize_enum" if control == "export_single" else "11deserializeQ"
    (owner, sec, offset, n), = [(obj, sec, offset, n) for obj in objects
                               for names, sec, offset, n in obj.functions()
                               if any(all(part in name for part in ("5Entry", "9BookOrder", key,
                                                                 "7StrRead")) for name in names)]
    code, fields = owner.body(sec, offset, n)
    if control:
        require(not same_code(code, fields, image.body(VA, SIZE)), "control matched")
        if control == "no_error_drop":
            require(n == SIZE and fields == FIELDS, "same-extent control")
            differences = [i for i, (a, b) in enumerate(zip(code, image.body(VA, SIZE)))
                           if a != b and not any(p <= i < p+w for p, w in fields)]
            require(differences == [873], "unexpected control difference")
            print("Non-relocation difference at +873")
        print("NEGATIVE", control, n, "bytes, rejected")
        return
    require((offset, n, fields) == (0, SIZE, FIELDS), "compiled extent and RELA fields")
    status = cause(owner.frame(sec, offset), image.frame(VA))
    require(status == "equal", "unwind " + status)
    for p, (kind, symbol, add) in owner.relocations(sec).items():
        k, fragment, _ = SITES[p]
        require((kind, add) == (k, -4) and fragment in owner.symbol(symbol), f"ELF field {p}")
    compiled_constants(objects, owner, sec)
    print("Unwind equal, compiled field table and location records checked")
    return code


def record(image, code, target):
    require(len(code) == SIZE and same_code(code, FIELDS, target), "non-relocation difference")
    rows = []
    for p, (kind, symbol, dest) in SITES.items():
        require(code[p:p+4] == bytes(4), "already placed")
        require(relative(target, p) == dest, f"destination {p}")
        if kind == 4 and p != 868:
            require(dest in image.fdes, "callee extent")
        rows.append(dict(offset=p, width=4, kind=kind, addend=-4, symbol=symbol, target_va=dest))
    item = dict(start=VA, end=VA+SIZE, source_offset=0, source_length=SIZE, bytes=SIZE,
                source_body_sha256=sha256(code).hexdigest(), target_body_sha256=sha256(target).hexdigest(),
                raw_equal_bytes=sum(a == b for a, b in zip(code, target)),
                non_relocation_bytes=SIZE - 4*len(rows), relocations=rows)
    return dict(records=[item], rustc="1.95.0", target=TRIPLE, caller_site=0x38A1FD3, field_names=LABELS)


def run():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    image = load_target()
    context(image)
    target = image.body(VA, SIZE)
    if args.write or args.rebuild:
        for i in range(2):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                opts = dependencies(root)
                code = build(image, root, opts)
                doc = record(image, code, target)
                if i == 0 and args.write:
                    DOC.write_text(json.dumps(doc, indent=2) + "\n")
                    BODY.write_bytes(code)
                require(doc == json.loads(DOC.read_bytes()) and code == BODY.read_bytes(), "rebuild differs")
                print("Offline build matches the saved record")
                if i == 1:
                    for ctrl in ("no_error_drop", "export_single", "narrow"):
                        build(image, root, opts, ctrl)
    code = BODY.read_bytes()
    require(record(image, code, target) == json.loads(DOC.read_bytes()), "saved record differs")
    for p in (0, 24, 84, 279, 489, 641, 735, 865):
        altered = bytearray(code)
        altered[p] ^= 1
        require(not same_code(altered, FIELDS, target), "bit control")
    for p in SITES:
        altered = bytearray(target)
        altered[p] ^= 1
        try:
            record(image, code, altered)
        except ValueError:
            continue
        raise ValueError("changed displacement accepted")
    print("893 bytes, 785 non-relocation bytes equal")
    print("8 code mutations and 27 changed displacements rejected")


if __name__ == "__main__":
    run()
