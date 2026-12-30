"""RE-010 #3912. Verify node #115 multisig signer receivers that own strings."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from layout import HERE, ROOT, inputs, model, source
from ownership import replay
from verify import RUST, ELFFile, BytesIO, require, sha, compare, place

TARGET = "x86_64-unknown-linux-gnu"
LOCKED = ROOT / "research/work-items/RE-002-node115-thinlto-std-vendor-census/sv1"
DEPS = ROOT / "work/action-wire-115/domain-proof/target"
FLAGS = ["--emit=obj,link", "-Clto=thin", "-Csave-temps", "-Ccodegen-units=1"]
TEXT = ["--crate-type=rlib", "-Cembed-bitcode=yes"]
# PLT32 operand offsets within the ten independently measured FDEs.
RECOVER = {1: 0x15d, 29: 0x1fb, 40: 0x194, 48: 0x194, 49: 0x1a0,
           51: 0x13b, 53: 0x12f, 54: 0x147, 69: 0x362, 75: 0x320}
DROP = {29: 0x44e1ad0, 40: 0x44e1a60, 48: 0x44e1a60, 49: 0x44e1a60,
        69: 0x44e1b20, 75: 0x44e2cd0}
GOT = {"_rjem_malloc": 0x64df480, "memcpy": 0x64df508, "_rjem_sdallocx": 0x64df4a0,
       "12handle_error": 0x64df498, "16panic_in_cleanup": 0x64df4c0}
RELATIVE = {0x64df480: 0x6355830, 0x64df4a0: 0x635de30,
            0x64df498: 0x141e264, 0x64df4c0: 0x1680cab, 0x64e0ad8: 0x1536a90}


def span(img, start):
    _, end = img.exact_fde(start)
    pos = img.offset(start)
    return img.blob[pos:pos+end-start]


def address(body, start, off):
    return start + off + 4 + struct.unpack_from("<i", body, off)[0]


def prepare(img, rows):
    elf = ELFFile(BytesIO(img.blob))
    for slot, target in RELATIVE.items():
        require(img.relative()[slot] == target, "relative binding")
        img.exact_fde(target)
    for section, slot, name, kind in [(".rela.plt", 0x64ee178, "_Unwind_Resume", 7),
                                      (".rela.dyn", 0x64df508, "memcpy", 6)]:
        rel = elf.get_section_by_name(section)
        symbol = elf.get_section(rel["sh_link"])
        r, = [r for r in rel.iter_relocations() if r["r_offset"] == slot]
        require(r["r_info_type"] == kind and symbol.get_symbol(r["r_info_sym"]).name == name,
                "import binding")
    pos = img.offset(0x63f0a50)
    thunk = img.blob[pos:pos+6]
    require(thunk[:2] == b"\xff\x25" and address(thunk, 0x63f0a50, 2) == 0x64ee178, "unwind PLT")
    for r in rows:
        i, start = r["index"], r["start"]
        require(img.relative()[r["slot"]] == start, "dispatcher binding")
        native = span(img, start)
        off = RECOVER[i]
        require(native[off-1] == 0xe8, f"recovery operand {i}")
        child = address(native, start, off)
        helper = span(img, child)
        require(len(helper) == 584 and helper[28] == 0xe8 and
                address(helper, child, 29) == r["wrapper"], "EIP-712 wrapper")
        img.exact_fde(r["wrapper"])
        require(helper[80:82] == b"\xff\x15" and
                address(helper, child, 82) == 0x64e0ad8, "curve reference")
        r.update(end=start+len(native), child=child, child_sha256=sha(helper))
        if i in DROP:
            r.update(drop=DROP[i], drop_sha256=sha(span(img, DROP[i])))
    require(len({r["child"] for r in rows}) == len({r["start"] for r in rows}) == 10,
            "ten distinct receivers and children")


def compile_one(code):
    deps = DEPS / TARGET / "release/deps"
    args = ["--target", TARGET, "-L", "dependency="+str(deps),
            "-L", "dependency="+str(DEPS/"release/deps")]
    for name in ("tikv_jemallocator", "ethers_core"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        args += ["--extern", f"{name}={lib}"]
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as tmp:
        path = Path(tmp)
        (path/"owned.rs").write_text(code, encoding="utf-8")
        (path/"text.rs").write_bytes((HERE/"text.rs").read_bytes())
        subprocess.run(RUST+TEXT+["text.rs"], cwd=path, check=True)
        subprocess.run(RUST+args+FLAGS+["--extern", "text=libtext.rlib", "owned.rs"],
                       cwd=path, check=True)
        obj, = path.glob("owned.owned.*.rcgu.o")
        return obj.read_bytes(), (path/"owned").read_bytes(), subprocess.check_output(["./owned"], cwd=path)


def bindings(elf, section, row, native):
    symtab = elf.get_section_by_name(".symtab")
    i, start = row["index"], row["start"]
    fields = []
    for r in elf.get_section_by_name(".rela"+section.name).iter_relocations():
        off, kind = r["r_offset"], r["r_info_type"]
        symbol = symtab.get_symbol(r["r_info_sym"])
        name = symbol.name or elf.get_section(symbol["st_shndx"]).name
        require(symbol["st_value"] == 0 and r["r_addend"] == -4, "RELA")
        if kind == 9:
            slot, = [s for k, s in GOT.items() if name.endswith(k)]
            require(native[off-2:off] == b"\xff\x15", "indirect call")
            dest = slot
        else:
            require(kind == 4 and native[off-1] == 0xe8, "direct call")
            if f"mod_{i}7recover17h" in name:
                require(off == RECOVER[i], "recovery offset")
                dest = row["child"]
            elif "drop_in_place" in name and "..Payload" in name:
                # rustc folds the identical two-string drop sections.
                owner = 40 if i in (40, 48, 49) else i
                require(f"mod_{owner}..Payload" in name, "drop family")
                dest = row["drop"]
            else:
                require(name == "_Unwind_Resume", "unexpected direct symbol")
                dest = 0x63f0a50
        require(address(native, start, off) == dest, "callee or import slot")
        fields.append(dict(offset=off, width=4, kind=kind, symbol=name, addend=-4, destination=dest))
    require(sum(f["destination"] == row["child"] for f in fields) == 1, "single recovery")
    return fields


def body_at(elf, name):
    sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(name)
    section = elf.get_section(sym["st_shndx"])
    off = sym["st_value"] - section["sh_addr"]
    require(sym["st_info"]["type"] == "STT_FUNC" and 0 <= off and
            off+sym["st_size"] <= section["sh_size"], "function bounds")
    return section, section.data()[off:off+sym["st_size"]]


def measure(img, elf, linked, row):
    start, i = row["start"], row["index"]
    name = f"check_{i}"
    native = span(img, start)
    section, body = body_at(elf, name)
    require(section.name == ".text."+name and len(native) == len(body) == section["sh_size"],
            "whole object function")
    fields = bindings(elf, section, row, native)
    check = compare(body, native, fields)
    require(check["relocation_qualified"] and place(body, start, fields) == native, "placement")
    _, executed = body_at(linked, name)
    require(compare(body, executed, fields)["relocation_qualified"], "linked test function")
    masks = {f["offset"]+n for f in fields for n in range(4)}
    for j, f in enumerate(fields):
        shifted = fields.copy()
        shifted[j] = dict(f, destination=f["destination"]+1)
        require(place(body, start, shifted) != native, "shifted destination")
    for j in range(len(body)):
        if j not in masks:
            changed = bytearray(body)
            changed[j] ^= 1
            require(not compare(changed, native, fields)["relocation_qualified"], "body mutation")
    require(len(body)-len(masks) == check["non_relocation_bytes"], "mask width")
    try:
        compare(body[:-1], native, fields)
    except ValueError:
        pass
    else:
        raise ValueError("accepted truncated body")
    print(f"{i:2} {start:#x} -> {row['child']:#x} -> {row['wrapper']:#x} "
          f"{check['raw_equal_bytes']}/{len(body)} raw, {len(fields)} RELA, {len(body)} placed")
    return body, dict(**row, symbol=name, source_body_sha256=sha(body),
                      target_body_sha256=sha(native), target_hex=native.hex(),
                      relocations=fields, comparison=check)


def run():
    compiler = subprocess.check_output(RUST[:2]+["-vV"], text=True)
    require("release: 1.95.0" in compiler and "LLVM version: 22.1.2" in compiler and
            "host: "+TARGET in compiler, "compiler")
    print(compiler.strip())
    img = model.load_image()
    print("Linux x86-64 #115", model.SHA256)
    rows = inputs()
    prepare(img, rows)
    expected = replay(img, rows)
    code = source(rows)
    obj, binary, output = compile_one(code)
    require(output == expected, "Rust cases disagree with static replay")
    obj2, binary2, output2 = compile_one(code)
    require((obj, output) == (obj2, output2), "repeat build")
    print("Two identical object builds, 7536 matching Rust cases per build", sha(output))
    elf, linked = ELFFile(BytesIO(obj)), ELFFile(BytesIO(binary))
    linked2 = ELFFile(BytesIO(binary2))
    records, raw = [], bytearray()
    for row in rows:
        body, record = measure(img, elf, linked, row)
        name = record["symbol"]
        require(body_at(linked, name)[1] == body_at(linked2, name)[1], "repeat linked body")
        records.append(dict(record, source_offset=len(raw)))
        raw.extend(body)
    total = sum(r["comparison"]["raw_equal_bytes"] for r in records)
    count = sum(len(r["relocations"]) for r in records)
    require(len(raw) == 7475 and count == 139, "family extent")
    print(f"10 FDEs, {total}/7475 raw, 6919/6919 unmasked, 7475/7475 placed")
    print("Rejected 6919 byte mutations, 139 shifted bindings and 10 truncations")
    doc = dict(target_sha256=model.SHA256, compiler=compiler, rust=RUST, text_flags=TEXT,
               flags=FLAGS, lock_sha256=sha((LOCKED/"Cargo.lock").read_bytes()),
               object_sha256=sha(obj), generated_rust_sha256=sha(code.encode()),
               replay_sha256=sha(output), records=records)
    return {"records.json": json.dumps(doc, indent=2)+"\n", "rebuilt.hex": raw.hex()+"\n"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for filename, text in run().items():
        if args.write:
            (HERE / filename).write_text(text, encoding="utf-8")
        require((HERE / filename).read_text(encoding="utf-8") == text, "stale " + filename)
        print(filename, sha(text.encode()))
