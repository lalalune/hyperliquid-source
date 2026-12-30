"""RE-010 #3912. Rebuild and bind the complete #115 standalone signer FDE."""
import json
import subprocess
import sys
import tempfile
from io import BytesIO
from pathlib import Path

from source import HERE, build, require, routes, source
from oracle import AGENT, DISPATCH, TABLE, arms, model, replay
from verify import FLAGS, ROOT, RUST, bind_table, place, sha
from byte_progress import compare
from elftools.elf.elffile import ELFFile


def compile_one(code):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        return build(Path(d), code)


def section(obj, img, children):
    elf = ELFFile(BytesIO(obj))
    symbols = elf.get_section_by_name(".symtab")
    symbol, = [s for s in symbols.iter_symbols() if s.name == "dispatch"]
    body = elf.get_section(symbol["st_shndx"])
    require(body.name == ".text.dispatch" and symbol["st_value"] == 0 and
            symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_size"] == len(body.data())
            == img.exact_fde(DISPATCH)[1] - DISPATCH, "whole object symbol")
    table = bind_table(elf, symbols, {"table": TABLE, "start": DISPATCH}, img)
    refs = {0x28: (2, ".rodata.dispatch", TABLE, None), 0x3c: (4, "5agent17h", AGENT, None)}
    for index, (call, slot, child) in children.items():
        refs[call+2-DISPATCH] = (9, f"route_{index}17h", slot, child)
    fields = []
    for r in elf.get_section_by_name(".rela.text.dispatch").iter_relocations():
        offset = r["r_offset"]
        kind, marker, dest, child = refs.pop(offset)
        sym = symbols.get_symbol(r["r_info_sym"])
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        require(sym["st_value"] == 0 and marker in name and r["r_info_type"] == kind and
                r["r_addend"] == -4, "object operand identity")
        fields.append(dict(offset=offset, width=4, kind=kind, symbol=name, addend=-4,
                           destination=dest, got_callee=child))
    require(not refs and len(fields) == 23, "complete relocation accounting")
    return body.data(), table, fields


def run():
    compiler = subprocess.check_output(RUST[:2] + ["-vV"], text=True)
    require("release: 1.95.0" in compiler and "LLVM version: 22.1.2" in compiler and
            "host: x86_64-unknown-linux-gnu" in compiler, "toolchain")
    print(compiler.strip())
    data = model.BINARY.read_bytes()
    require(sha(data) == model.SHA256, "target")
    print("Linux x86-64 #115", model.SHA256)
    img = model.Image(data)
    rows = routes()
    children = arms(img, rows)
    expected = replay(img, children)
    require(len(expected.splitlines()) == 1631, "scenario count")
    print("1631 static comparisons including 42 nonce rejections", sha(expected))
    (ROOT / "work").mkdir(exist_ok=True)
    rust = source(rows)
    obj, output = compile_one(rust)
    require(output == expected and (obj, output) == compile_one(rust), "repeat build and replay")
    print("Two identical object builds, 1631 Rust comparisons each")
    body, table, fields = section(obj, img, children)
    pos = img.offset(DISPATCH)
    target = data[pos:pos+len(body)]
    comparison = compare(body, target, fields)
    placed = place(body, DISPATCH, fields)
    require(comparison["relocation_qualified"] and placed == target, "whole placed body")
    print(f"{DISPATCH:#x}..{DISPATCH+len(body):#x} raw {comparison['raw_equal_bytes']}/{len(body)}, "
          f"{comparison['non_relocation_bytes']} unmasked, {len(body)} placed")
    for r in fields:
        r["destination"] += 1
        require(place(body, DISPATCH, fields) != target, "shifted operand")
        r["destination"] -= 1
    for i in range(len(body)):
        changed = bytearray(placed)
        changed[i] ^= 1
        require(bytes(changed) != target, "byte mutation")
    require(place(body[:-1], DISPATCH, fields) != target, "truncation")
    print("Rejected 23 shifted bindings, 92 changed table slots, 3913 byte changes and truncation")
    reversed_rust = source(rows, reverse=True)
    control, response = compile_one(reversed_rust)
    other, table2, fields2 = section(control, img, children)
    mismatch = compare(other, target, fields2)
    require(response == output and table == table2 and fields == fields2 and
            mismatch["non_relocation_difference_offsets"] == list(range(0x858, 0x861)),
            "reversed comparison")
    print("Reversed nonce operands preserve results and change nine unmasked bytes")
    record = dict(start=DISPATCH, end=DISPATCH+len(body), source_offset=0, symbol="dispatch",
                  object_sha256=sha(obj), generated_rust_sha256=sha(rust.encode()),
                  replay_sha256=sha(output), target_body_sha256=sha(target), target_hex=target.hex(),
                  source_body_sha256=sha(body), table=TABLE, table_sha256=table,
                  arm_offsets=[int(r["standalone_va"], 16)-DISPATCH for r in rows],
                  relocations=fields, comparison=comparison)
    meta = dict(target_sha256=model.SHA256, compiler=compiler, rust=RUST+FLAGS, records=[record],
                reversed_operands=dict(object_sha256=sha(control), source_body_sha256=sha(other),
                                       generated_rust_sha256=sha(reversed_rust.encode()),
                                       source_hex=other.hex(), comparison=mismatch))
    return {"records.json": json.dumps(meta, indent=2)+"\n", "rebuilt.hex": body.hex()+"\n"}


if __name__ == "__main__":
    for name, text in run().items():
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text, encoding="utf-8")
        require((HERE / name).read_text(encoding="utf-8") == text, "stale " + name)
        print(name, sha(text.encode()))
