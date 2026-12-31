"""Rebuild the admission getter from the owned admission library and Action layout."""
from pathlib import Path
import hashlib
import json
import re
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_signing_digest_115 as m
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END, TABLE = 0x36c2030, 0x36c204e, 0x79dd60
BINDING = ROOT / "src/node115-action-admission-binding/lib.rs"


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def source():
    # Use only the independent native layout. Read class values from the
    # same crate used for MultiSig prechecks. No target input to compilation.
    layout = HERE.with_name("RE-010-node115-action-delay-bindings") / "weight.rs"
    src = layout.read_text().split("fn count(")[0]
    src = src.replace("use std::num::NonZeroU64 as Weight;\n", "")
    variants = src.split("pub enum Action {")[1].split("}")[0]
    names = re.findall(r"^    (\w+)", variants, re.M)
    require(names == ["Inner" if i == 20 else f"A{i+0x86:x}" for i in range(92)], "layout")
    arms = [f"        Action::{name} {{ .. }} => binding::ACTIONS[{i}].admission,"
            for i, name in enumerate(names)]
    return src + "\n".join(["pub fn class(action: &Action) -> binding::AdmissionClass {",
                             "    match action {", *arms, "    }", "}", ""])


def build():
    cmd = ["rustc", "+1.95.0", "-C", "opt-level=3", "-C", "overflow-checks=yes"]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        subprocess.run(cmd + ["--edition=2024", "--crate-name", "binding",
                              "--crate-type", "rlib", str(BINDING)], cwd=tmp, check=True)
        (Path(tmp)/"selector.rs").write_text(source())
        subprocess.run(cmd + ["--edition=2021", "--crate-name", "wire", "--crate-type", "lib",
                              "--emit=obj", "--extern", "binding=libbinding.rlib", "selector.rs"],
                       cwd=tmp, check=True)
        return (Path(tmp)/"wire.o").read_bytes()


def compare(body, target, table, original):
    require(len(body) == len(target) == 30, "extent")
    require(len(table) == 92 and table == original, "data")
    require(body[21:25] == bytes(4), "object field")
    fixed = bytearray(body)
    struct.pack_into("<i", fixed, 21, TABLE-4-(START+21))
    require(fixed == target, "body")


def extract(obj, image):
    secs = sections(obj)

    def section(name):
        s, = [s for s in secs if s["name"] == name]
        return obj[s["offset"]:s["offset"]+s["size"]]

    name, = [s["name"] for s in secs if s["name"].startswith(".text._ZN4wire5class17h")]
    body = section(name)
    off, info, addend = struct.unpack("<QQq", section(".rela"+name))
    shndx, value = struct.unpack_from("<HQ", section(".symtab"), 24*(info >> 32)+6)
    rodata = secs[shndx]["name"]
    require(rodata.startswith(".rodata.") and (off, info & 0xffffffff, addend, value) ==
            (21, 2, -4, 0), "PC32 binding")
    table = section(rodata)
    target = image.blob[image.offset(START):image.offset(END-1)+1]
    original = image.blob[image.offset(TABLE):image.offset(TABLE)+92]
    compare(body, target, table, original)
    for i in range(122):
        changed = bytearray(body+table)
        changed[i] ^= 1
        try:
            compare(changed[:30], target, changed[30:], original)
        except ValueError:
            continue
        raise AssertionError("mutation accepted")
    relocation = dict(offset=off, kind=2, addend=addend, section=rodata, symbol_value=value)
    record = dict(target_sha256=TARGET, start=START, end=END, slot=0x64e7860,
                  symbol=name[6:], fixture_sha256=sha(source().encode()), object_sha256=sha(obj),
                  target_hex=target.hex(), target_body_sha256=sha(target), source_body_sha256=sha(body),
                  differences=[i for i in range(30) if body[i] != target[i]], relocations=[relocation],
                  table_va=TABLE, target_table_hex=original.hex(), object_table_hex=table.hex())
    return {"selector.hex": body.hex()+"\n", "selector.json": json.dumps(record, indent=2, sort_keys=True)+"\n"}


def main():
    image = m.load_image(expected=TARGET)
    require(image.exact_fde(START) == (START, END), "exact FDE")
    require(image.relative()[0x64e7860] == START, "precheck edge")
    print(HERE.name, TARGET)
    for attempt in range(2):
        for file, content in extract(build(), image).items():
            if sys.argv[1:] == ["--write"] and attempt == 0:
                (HERE/file).write_text(content)
            require((HERE/file).read_text() == content, file)
            print(attempt+1, file, sha(content.encode()))
    print("30-byte FDE, PC32 at +21, 92 data bytes equal, 122 corruptions rejected per build")


if __name__ == "__main__":
    main()
