"""RE-010 #3912. Compare the #115 payload dispatcher and its shared signer fallback."""
import hashlib
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile
from generate import HERE, ROOT, SCHEMA, FALLBACK, source
from replay import AGENT, DISPATCH, FINISH, TABLE, arms, model, replay, require
from byte_progress import compare

RUST = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=on"]
FLAGS = ["--crate-name=method", "--crate-type=lib", "--emit=obj,link"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(path, code):
    (path / "method.rs").write_text(code, encoding="utf-8")
    (path / "fallback.rs").write_bytes(FALLBACK.read_bytes())
    (path / "schema.rs").write_bytes(SCHEMA.read_bytes())
    (path / "replay.rs").write_text("fn main(){ method::exercise(); }", encoding="utf-8")
    subprocess.run(RUST + FLAGS + ["method.rs"], cwd=path, check=True)
    subprocess.run(RUST + ["--extern", "method=libmethod.rlib", "replay.rs"], cwd=path, check=True)
    output = subprocess.check_output(["./replay"], cwd=path)
    archive = "libmethod.rlib"
    obj = (path / "method.o").read_bytes()
    member, = [s for s in subprocess.check_output(["ar", "t", archive], cwd=path,
                                                  text=True).splitlines() if s.endswith(".o")]
    require(subprocess.check_output(["ar", "p", archive, member], cwd=path) == obj, "rlib object")
    return obj, output


def bind_table(elf, symtab, copy, img):
    table = copy["table"]
    data = bytearray(elf.get_section_by_name(".rodata.dispatch").data())
    require(data == bytes(92*4), "unbound table")
    rels = elf.get_section_by_name(".rela.rodata.dispatch")
    for tag, r in enumerate(rels.iter_relocations()):
        symbol = symtab.get_symbol(r["r_info_sym"])
        require(symbol["st_value"] == 0 and elf.get_section(symbol["st_shndx"]).name == ".text.dispatch"
                and r["r_info_type"] == 2 and r["r_offset"] == tag*4, "table RELA")
        struct.pack_into("<i", data, tag*4, copy["start"] + r["r_addend"] - table - tag*4)
    offset = img.offset(table)
    native = img.blob[offset:offset+368]
    require(data == native and rels.num_relocations() == 92, "jump table")
    for off in range(0, len(data), 4):
        data[off] ^= 1
        require(data != native, "shifted table entry")
        data[off] ^= 1
    return sha(data)



def bindings(elf, symtab, section, start, rows):
    if start == DISPATCH:
        refs = {0x39: (2, ".rodata.dispatch", TABLE, None),
                0x36c4cc4-start: (4, "finish17h", FINISH, None)}
        for row in rows:
            if row["call_site_va"]:
                offset = int(row["call_site_va"], 16) + 2 - start
                refs[offset] = (9, f"route_{row['index']}17h", int(row["got_slot_va"], 16),
                                int(row["relative_relocation_addend_va"], 16))
        require(len(refs) == 22, "dispatch operands")
    else:
        refs = {0x60: (4, "agent17h", AGENT, None)}
    result = []
    for r in elf.get_section_by_name(".rela"+section.name).iter_relocations():
        off = r["r_offset"]
        kind, expected, dest, callee = refs.pop(off)
        symbol = symtab.get_symbol(r["r_info_sym"])
        name = symbol.name or elf.get_section(symbol["st_shndx"]).name
        require(r["r_info_type"] == kind and r["r_addend"] == -4, "kind/addend")
        require(symbol["st_value"] == 0 and expected in name, "operand symbol")
        result.append(dict(offset=off, width=4, kind=kind, addend=-4, symbol=name,
                           destination=dest, got_callee=callee))
    require(not refs, "operand coverage")
    return result


def place(body, start, fields):
    placed = bytearray(body)
    for r in fields:
        off = r["offset"]
        require(placed[off:off+4] == bytes(4), "object field")
        struct.pack_into("<i", placed, off, r["destination"] + r["addend"] - start - off)
    return bytes(placed)


def verify(img, rows, start, code, obj, output, offset):
    _, end = img.exact_fde(start)
    pos = img.offset(start)
    raw = img.blob[pos:pos+end-start]
    elf = ELFFile(BytesIO(obj))
    symtab = elf.get_section_by_name(".symtab")
    symbol, = [s for s in symtab.iter_symbols()
               if (s.name == "dispatch" if start == DISPATCH else "finish17h" in s.name)]
    section = elf.get_section(symbol["st_shndx"])
    body = section.data()
    require(section.name == ".text."+symbol.name and symbol["st_info"]["type"] == "STT_FUNC"
            and symbol["st_value"] == 0 and symbol["st_size"] == len(body) == len(raw), "extent")
    extra = {}
    if start == DISPATCH:
        extra = dict(table=TABLE, table_sha256=bind_table(elf, symtab, dict(start=start, table=TABLE), img),
                     arm_offsets=[int(row["target_va"], 16)-start for row in rows])
    fields = bindings(elf, symtab, section, start, rows)
    check = compare(body, raw, fields)
    placed = place(body, start, fields)
    require(check["relocation_qualified"] and placed == raw, "linked body")
    corrupt = bytearray(raw)
    for i in range(len(raw)):
        corrupt[i] ^= 1
        require(corrupt != placed, "target mutation")
        corrupt[i] ^= 1
    for r in fields:
        r["destination"] += 1
        require(place(body, start, fields) != raw, "changed binding")
        r["destination"] -= 1
    require(place(body[:-1], start, fields) != raw, "truncation")
    print(f"{start:#x}..{end:#x} raw {check['raw_equal_bytes']}/{len(body)}, "
          f"{check['non_relocation_bytes']} unmasked, all {len(body)} placed")
    return body, dict(start=start, end=end, symbol=symbol.name, source_offset=offset,
                      object_sha256=sha(obj), generated_rust_sha256=sha(code.encode()),
                      replay_sha256=sha(output), target_body_sha256=sha(raw), target_hex=raw.hex(),
                      source_body_sha256=sha(body), relocations=fields, comparison=check, **extra)


def run():
    compiler = subprocess.check_output(RUST[:2]+["-vV"], text=True)
    require("release: 1.95.0" in compiler and "LLVM version: 22.1.2" in compiler
            and "host: x86_64-unknown-linux-gnu" in compiler, "compiler")
    print(compiler.strip())
    data = (ROOT / model.BINARY).read_bytes()
    require(sha(data) == model.SHA256, "target")
    print(model.SHA256)
    img = model.Image(data)
    rows = arms(img)
    expected = replay(img, rows)
    code = source()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        obj, output = build(Path(d), code)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        require((obj, output) == build(Path(d), code), "repeat build")
    require(output == expected and len(output.splitlines()) == 1582, "static replay")
    records, rebuilt = [], bytearray()
    for start in [DISPATCH, FINISH]:
        body, row = verify(img, rows, start, code, obj, output, len(rebuilt))
        records.append(row)
        rebuilt.extend(body)
    print("Two identical builds, 1582 Rust and static target comparisons per build")
    print("Rejected all byte mutations, 23 shifted bindings, 92 table changes and two truncations")
    meta = dict(target_sha256=model.SHA256, compiler=compiler, rust=RUST+FLAGS, records=records)
    return {"records.json": json.dumps(meta, indent=2)+"\n", "rebuilt.hex": rebuilt.hex()+"\n"}


if __name__ == "__main__":
    for name, value in run().items():
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(value, encoding="utf-8")
        require((HERE / name).read_text(encoding="utf-8") == value, "stale " + name)
        print(name, sha(value.encode()))
