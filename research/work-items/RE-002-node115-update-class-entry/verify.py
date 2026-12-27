"""Offline comparison of a compact JSON update_class entry. Run from the repository root."""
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

VA = 0x50983D0
SIZE = 544
TRIPLE = "x86_64-unknown-linux-gnu"
# Exact RELA offsets, types, symbol fragments and independent node destinations.
SITES = {
    103: (4, "27format_escaped_str_contents", 0x50A3510),
    209: (2, ".Lanon.", 0x459B10),
    223: (2, ".Lanon.", 0x91C232),
    236: (4, "27format_escaped_str_contents", 0x50A3510),
    288: (2, ".Lanon.", 0x91C251),
    295: (2, "rel.ro.", 0x64A1EA0),
    306: (9, "9panicking5panic", 0x64DF730),
    **{p: (4, "21do_reserve_and_handle", 0x5963A10) for p in (339, 378, 411, 444, 477, 522)},
}
FIELDS = tuple((p, 4) for p in SITES)
LABELS = {209: b"Fallback", 223: b"Normal", 288: b"internal error: entered unreachable code"}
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
    require(image.fdes[0x51CCCC0]["end"] == 0x51CCCC0 + 365, "event writer")
    # lea rcx, [rbx+0xc0] / lea rsi, [rip+key] / lea rdi, [rsp+8] / mov edx, 12 / call
    call = image.body(0x51CCCC0, 365)[0x37:0x54]
    require(call[:10].hex() == "488d8bc0000000488d35"
            and call[14:25].hex() == "488d7c2408ba0c000000e8", "event argument setup")
    key = 0x51CCD05 + struct.unpack_from("<i", call, 10)[0]
    require(key == 0x91FC2F and contents(image, ".rodata", key, 12) == b"update_class", "key")
    require(0x51CCD14 + struct.unpack_from("<i", call, 25)[0] == VA, "entry caller")
    for p, literal in LABELS.items():
        require(contents(image, ".rodata", SITES[p][2], len(literal)) == literal, "target literal")
    loc = 0x64A1EA0
    file = b"/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json/src/ser.rs"
    require(struct.unpack("<QQII", contents(image, ".data.rel.ro", loc, 24))
            == (0, len(file), 641, 42), "panic location")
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
        require((kind, zero, line, col) == (1, 0, 641, 42)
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
    for path in (root / "target" / TRIPLE / "release/deps").glob("update_class-*.update_class.*.rcgu.o"):
        o = Object(path.read_bytes())
        for names, sec, start, size in o.functions():
            for name in names:
                if "27format_escaped_str_contents" in name or "21do_reserve_and_handle" in name:
                    helpers[name] = (o, sec, start, size)
                if "15serialize_entry" in name and "11UpdateClass" in name:
                    objects.append((o, name, sec, start, size))
    (obj, name, sec, start, size), = objects
    code, fields = obj.body(sec, start, size)
    if control == "wrong_label":
        require(same_code(code, fields, image.body(VA, SIZE)), "same-size control code")
        sym = obj.relocations(sec)[209][1]
        _, _, data_sec, offset, _ = obj.syms[sym]
        require(obj.section(data_sec)[offset:] == b"Failover", "changed label")
        try:
            object_data(obj, sec, sym, 209)
        except ValueError:
            print("NEGATIVE wrong_label", size, "bytes, same code rejected by literal check")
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
    for p in (103, 339):
        name = obj.symbol(obj.relocations(sec)[p][1])
        helper, section, off, length = helpers[name]
        dst = SITES[p][2]
        buf, rel = helper.body(section, off, length)
        if p == 339:
            require(image.fdes[dst]["end"] == dst + 142, "node reserve extent")
            print(f"Reserve helper at {dst:#x} is 142 bytes on node, {length} bytes here, excluded")
            continue
        require(image.fdes[dst]["end"] == dst + length and same_code(buf, rel, image.body(dst, length)),
                f"helper at {dst:#x}")
        require(cause(helper.frame(section, off), image.frame(dst)) == "equal", "helper unwind")
        print(f"Helper {dst:#x} matches {length - sum(w for _, w in rel)} fixed bytes of {length}")
    print("Unwind equal, both enum literals and panic location verified")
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
                  relocations=relocations, caller=0x51CCD0F, key="update_class")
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
        for control in ("", "", "wrong_length", "wrong_label"):
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                for filename in ("main.rs", "Cargo.lock"):
                    shutil.copyfile(HERE / filename, root / filename)
                manifest = (HERE / "Cargo.toml").read_text()
                local = root / "serde_json-1.0.154"
                vendor = ROOT / "src/node-runtime/vendor" / local.name
                shutil.copytree(vendor, local)
                ser = local / "src/ser.rs"
                require(sha256(ser.read_bytes()).hexdigest()
                        == "f2b8cc0b97e30c49dbc58698fa22c14a7d56ea616cdb57b067835a59af49a75f",
                        "pinned ser.rs")
                source = ser.read_text()
                marker = "fn format_escaped_str_contents<"
                require(source.count(marker) == 1, "escape helper declaration")
                ser.write_text(source.replace(marker, "#[inline(never)] " + marker))
                manifest = manifest.replace("../../../src/node-runtime/vendor/serde_json-1.0.154", local.name)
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
    print("544 bytes, 492 non-relocation bytes equal, 13 fields and update_class caller verified")
    print("492 code mutations and 13 changed displacements rejected")


if __name__ == "__main__":
    run()
