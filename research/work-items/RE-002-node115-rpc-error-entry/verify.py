"""Offline comparison of a compact JSON error-code entry. Run from the repository root."""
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

VA = 0x173E180
SIZE = 409
TRIPLE = "x86_64-unknown-linux-gnu"
# Exact RELA offsets, types, symbol fragments and independent node destinations.
SITES = {
    75: (4, "13serialize_str", 0x173D560),
    115: (2, ".rodata.", 0x47F4BC),
    187: (4, "4itoalNt", 0x1704B70),
    229: (9, "memcpy", 0x64DF508),
    260: (2, ".rodata.", 0x480276),
    267: (2, "rel.ro.", 0x640E838),
    278: (9, "9panicking5panic", 0x64DF730),
    302: (4, "21do_reserve_and_handle", 0x16E0CD0),
    339: (4, "21do_reserve_and_handle", 0x16E0CD0),
    387: (4, "21do_reserve_and_handle", 0x16E0CD0),
}
FIELDS = tuple((p, 4) for p in SITES)
ARMS = (128, 161, 142, 149, 135, 168, 175, 156)
MESSAGE = b"internal error: entered unreachable code"
BODY = HERE / "bodies.bin"
RECORD = HERE / "records.json"


def contents(image, section, address, length):
    at = image._offset(section, address)
    return image.data[at:at + length]


def context(image, target):
    require(image.fdes[VA]["end"] == VA + SIZE, "FDE extent")
    for p, (kind, _, expected) in SITES.items():
        addr = VA + p + 4 + struct.unpack_from("<i", target, p)[0]
        require(addr == expected, f"displacement at {p}")
        if kind == 4:
            require(addr in image.fdes, "direct call destination")
    require(image.slots[0x64DF730] == "0x1680e60" and 0x1680E60 in image.fdes, "panic GOT")
    syms = list(image._symtab(".dynsym", ".dynstr"))
    rel = image.secs[".rela.dyn"]
    dynamic = image.data[rel["offset"]:rel["offset"] + rel["size"]]
    slot, = [(syms[info >> 32][0], info & 0xffffffff, add)
             for at, info, add in struct.iter_unpack("<QQq", dynamic) if at == 0x64DF508]
    require(slot == ("memcpy", 6, 0), "memcpy GLOB_DAT")
    base = 0x47F4BC
    offsets = struct.unpack("<8i", contents(image, ".rodata", base, 32))
    require(tuple(base + x - VA for x in offsets) == ARMS, "jump table")
    require(contents(image, ".rodata", 0x480276, 40) == MESSAGE, "panic string")
    loc = 0x640E838
    file = b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs"
    require(struct.unpack("<QQII", contents(image, ".data.rel.ro", loc, 24))
            == (0, len(file), 641, 42), "panic location")
    require(image.slots[loc] == "0x449ad3" and contents(image, ".rodata", 0x449AD3, len(file)) == file,
            "panic file")


def object_data(o, sec, ia, p):
    _, _, ix, offset, _ = o.syms[ia]
    data = o.section(ix)[offset:]
    fields = o.relocations(ix)
    if p == 115:
        require(data == bytes(32) and sorted(fields) == list(range(0, 32, 4)), "table layout")
        for q, (kind, symbol, add) in fields.items():
            _, _, ref, value, _ = o.syms[symbol]
            require((kind, ref, value + add - q) == (2, sec, ARMS[q // 4]), "compiled table")
    elif p == 260:
        require(data == MESSAGE and not fields, "compiled panic string")
    else:
        require(list(fields) == [0], "compiled source file pointer")
        kind, symbol, add = fields[0]
        _, _, ref, value, _ = o.syms[symbol]
        zero, n, line, col = struct.unpack("<QQII", data)
        path = o.section(ref)[value + add:value + add + n]
        require((kind, zero, line, col) == (1, 0, 641, 42)
                and len(path) == n and path.endswith(b"/serde_json-1.0.154/src/ser.rs"), "compiled location")


def compile_probe(root, image, control=""):
    env = dict(os.environ, CARGO_HOME=str(root / "home"), CARGO_TARGET_DIR=str(root / "target"),
               RUSTFLAGS="-Csymbol-mangling-version=v0 -Clinker=/usr/bin/true -Csave-temps -Awarnings")
    cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--target", TRIPLE]
    if control:
        cmd += ["--", "--cfg", control]
    subprocess.run(cmd, env=env, cwd=root, check=True, stdout=subprocess.PIPE)
    require(not (root / "home/registry").exists(), "registry access")
    objects = []
    for path in (root / "target" / TRIPLE / "release/deps").glob("rpc_entry-*.rpc_entry.*.rcgu.o"):
        o = Object(path.read_bytes())
        for names, sec, start, size in o.functions():
            for name in names:
                if "15serialize_entry" in name and "4Code" in name:
                    objects.append((o, name, sec, start, size))
    (obj, name, sec, start, size), = objects
    code, fields = obj.body(sec, start, size)
    if control:
        require(not same_code(code, fields, image.body(VA, SIZE)), "negative matched")
        print("NEGATIVE", control, size, "bytes, rejected")
        return
    require((start, size, fields) == (0, SIZE, FIELDS), "function and fields")
    require(cause(obj.frame(sec, start), image.frame(VA)) == "equal", "unwind")
    for p, (kind, symbol, add) in obj.relocations(sec).items():
        expected, fragment, _ = SITES[p]
        require((kind, add) == (expected, -4) and fragment in obj.symbol(symbol), f"compiled field {p}")
        if kind == 2:
            object_data(obj, sec, symbol, p)
    print("Unwind equal, all eight compiled table destinations verified")
    return code


def generate(image, code):
    target = image.body(VA, SIZE)
    require(same_code(code, FIELDS, target), "non-relocation difference")
    require(all(code[p:p + 4] == bytes(4) for p in SITES), "relocation contents")
    relocations = [dict(offset=p, width=4, kind=k, addend=-4, symbol=s, target_va=addr)
                   for p, (k, s, addr) in SITES.items()]
    record = dict(start=VA, end=VA + SIZE, bytes=SIZE, source_offset=0,
                  source_body_sha256=sha256(code).hexdigest(), target_body_sha256=sha256(target).hexdigest(),
                  raw_equal_bytes=sum(a == b for a, b in zip(code, target)), non_relocation_bytes=369,
                  relocations=relocations, table_targets=[VA + p for p in ARMS])
    return dict(rustc="1.95.0", target=TRIPLE, records=[record])


def run():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    image = load_target()
    target = image.body(VA, SIZE)
    context(image, target)
    if args.write or args.rebuild:
        for control in ("", "", "wrong_value", "wrong_method"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for filename in ("main.rs", "Cargo.lock"):
                    shutil.copyfile(HERE / filename, root / filename)
                manifest = (HERE / "Cargo.toml").read_text()
                (root / "Cargo.toml").write_text(manifest.replace("../../../src/", str(ROOT / "src") + "/"))
                built = compile_probe(root, image, control)
                if control:
                    continue
                doc = generate(image, built)
                if args.write:
                    BODY.write_bytes(built)
                    RECORD.write_text(json.dumps(doc, indent=2) + "\n")
                    args.write = False
                require(built == BODY.read_bytes() and doc == json.loads(RECORD.read_bytes()), "rebuild")
                print("Offline build matches the saved record")
    code = BODY.read_bytes()
    require(generate(image, code) == json.loads(RECORD.read_bytes()), "record")
    for p in (0, 79, 129, 136, 143, 150, 171, 408):
        changed = bytearray(code)
        changed[p] ^= 1
        require(not same_code(changed, FIELDS, target), "bit control")
    for p in SITES:
        changed = bytearray(target)
        changed[p] ^= 1
        try:
            context(image, changed)
        except ValueError:
            continue
        raise ValueError("changed displacement accepted")
    print("409 bytes, 369 non-relocation bytes equal, 10 fields and 8 jump targets verified")
    print("8 code mutations and 10 changed displacements rejected")


if __name__ == "__main__":
    run()
