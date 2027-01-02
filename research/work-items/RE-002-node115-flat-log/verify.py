"""Offline comparison of a flattened JSON log entry. Run from the repository root."""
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

VA = 0x50B4120
SIZE = 283
TRIPLE = "x86_64-unknown-linux-gnu"
# Exact RELA offsets, types, symbol fragments and independent node destinations.
SITES = {
    61: (4, "13write_address", 0x5083220),
    77: (2, ".Lanon.", 0x93E634),
    93: (4, "15serialize_entry", 0x5074410),
    109: (2, ".Lanon.", 0x45A158),
    125: (4, "11write_bytes", 0x507A4C0),
    212: (4, "21do_reserve_and_handle", 0x5963A10),
    231: (2, ".Lanon.", 0x91C251),
    238: (2, "rel.ro.", 0x64A1ED0),
    249: (9, "9panicking5panic", 0x64DF730),
    273: (4, "21do_reserve_and_handle", 0x5963A10),
}
FIELDS = tuple((p, 4) for p in SITES)
LABELS = {77: b"topics", 109: b"data", 231: b"internal error: entered unreachable code"}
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
    def check(addr, size, site, pattern):
        require(image.fdes[addr]["end"] == addr + size, "neighbor extent")
        start = site - addr
        expected = bytes.fromhex(pattern)
        require(image.body(addr, size)[start:start + len(expected)] == expected, f"context at {site:#x}")

    # At both sites the address is 56 bytes after the topics field.
    check(0x5084680, 695, 0x5084759, "498d442438 4889442408 4c89642410")
    check(0x5084680, 695, 0x50847B1, "498d4424c8")
    check(0x5084680, 695, 0x50847C5, "4c89642408 4889442410")
    check(0x5084680, 695, 0x50847DA, "4983c450 4983c5b0")
    for call in (0x5084770, 0x50847D5):
        check(0x5084680, 695, call, "e8" + struct.pack("<i", VA - call - 5).hex())
    check(0x5083220, 356, 0x5083280, "488d35" + struct.pack("<i", 0x91B3D8 - 0x5083287).hex()
          + "ba07000000")
    require(contents(image, ".rodata", 0x91B3D8, 7) == b"address", "first key")
    check(0x5074410, 648, 0x50744FA, "49c1e405")  # 32-byte element width
    check(0x507A4C0, 392, 0x507A566, "488b7b08 488b7310 4c89f2 e86aa10300 31c0")
    for p, literal in LABELS.items():
        require(contents(image, ".rodata", SITES[p][2], len(literal)) == literal, "target literal")
    loc = 0x64A1ED0
    file = b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs"
    require(struct.unpack("<QQII", contents(image, ".data.rel.ro", loc, 24))
            == (0, len(file), 678, 42), "panic location")
    require(image.slots[loc] == "0x449ad3" and contents(image, ".rodata", 0x449AD3, len(file)) == file,
            "panic file")


def object_data(o, sec, ia, p):
    _, _, ix, offset, _ = o.syms[ia]
    data = o.section(ix)[offset:]
    fields = o.relocations(ix)
    if p in LABELS:
        require(data == LABELS[p] and not fields, f"compiled literal {p}")
    else:
        require(list(fields) == [0], "compiled source file pointer")
        kind, symbol, add = fields[0]
        _, _, ref, value, _ = o.syms[symbol]
        zero, n, line, col = struct.unpack("<QQII", data)
        path = o.section(ref)[value + add:value + add + n]
        require((kind, zero, line, col) == (1, 0, 678, 42)
                and len(path) == n and (b"/" + path).endswith(b"/serde_json-1.0.154/src/ser.rs"), "compiled location")


def compile_probe(root, image, control=""):
    env = dict(os.environ, CARGO_HOME=str(root / "home"), CARGO_TARGET_DIR=str(root / "target"),
               RUSTFLAGS="-Csymbol-mangling-version=v0 -Clinker=/usr/bin/true -Csave-temps -Awarnings")
    cmd = ["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--target", TRIPLE]
    if control:
        cmd += ["--", "--cfg", control]
    subprocess.run(cmd, env=env, cwd=root, check=True, stdout=subprocess.PIPE)
    require(not (root / "home/registry").exists(), "registry access")
    objects = []
    helpers = {}
    for path in sorted((root / "target" / TRIPLE / "release/deps").glob("flat_log-*.flat_log.*.rcgu.o")):
        o = Object(path.read_bytes())
        for names, sec, start, size in o.functions():
            for name in names:
                if any(k == 4 and fragment in name for k, fragment, _ in SITES.values()):
                    helpers[name] = (o, sec, start, size)
                if "9LogRecord9serialize" in name:
                    objects.append((o, name, sec, start, size))
    (obj, name, sec, start, size), = objects
    code, fields = obj.body(sec, start, size)
    if control == "wrong_key":
        require(same_code(code, fields, image.body(VA, SIZE)), "same-size control code")
        sym = obj.relocations(sec)[77][1]
        _, _, data_sec, offset, _ = obj.syms[sym]
        require(obj.section(data_sec)[offset:] == b"events", "changed label")
        try:
            object_data(obj, sec, sym, 77)
        except ValueError:
            print("NEGATIVE wrong_key", size, "bytes, same code rejected by literal check")
            return
        raise ValueError("wrong label accepted")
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
    require("5Topic" in obj.symbol(obj.relocations(sec)[93][1]), "topics writer")
    require(obj.relocations(sec)[212][1] == obj.relocations(sec)[273][1], "reserve identity")
    for p in (61, 93, 125, 212):
        name = obj.symbol(obj.relocations(sec)[p][1])
        helper, section, off, length = helpers[name]
        dst = SITES[p][2]
        extent = image.fdes[dst]["end"] - dst
        print(f"Helper {dst:#x} on node {extent} bytes, in object {length} bytes, excluded")
    print("Unwind equal, both key literals and panic location verified")
    return code


def generate(image, code):
    target = image.body(VA, SIZE)
    require(same_code(code, FIELDS, target), "non-relocation difference")
    require(all(code[p:p + 4] == bytes(4) for p in SITES), "relocation contents")
    relocations = [dict(offset=p, width=4, kind=k, addend=-4, symbol=s, target_va=addr)
                   for p, (k, s, addr) in SITES.items()]
    record = dict(start=VA, end=VA + SIZE, bytes=SIZE, source_offset=0, source_length=SIZE,
                  source_body_sha256=sha256(code).hexdigest(), target_body_sha256=sha256(target).hexdigest(),
                  raw_equal_bytes=sum(a == b for a, b in zip(code, target)), non_relocation_bytes=SIZE - 4 * len(SITES),
                  relocations=relocations, calls=[0x5084770, 0x50847D5], keys=["address", "topics", "data"])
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
        for control in ("", "", "wrong_length", "wrong_key"):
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
    covered = {off + i for off in SITES for i in range(4)}
    for p in set(range(SIZE)) - covered:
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
    print("283 bytes, 243 non-relocation bytes equal, 10 fields and two log calls verified")
    print("243 code mutations and 10 changed displacements rejected")


if __name__ == "__main__":
    run()
