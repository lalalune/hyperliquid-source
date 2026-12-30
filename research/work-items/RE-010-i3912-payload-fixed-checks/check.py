"""RE-010 #3912. Verify ten fixed-size #115 payload signer receivers offline."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from layout import HERE, ROOT, TYPES, inputs, source
from verify import FLAGS, RUST, build, compare, model, place, require, sha, ELFFile, BytesIO

ACT, OUT = model.ACT, model.OUT
CTX, SIG, USER, OUTER = ACT + 0x300, ACT + 0x600, ACT + 0x500, ACT + 0x514
RDI, RSI, RDX, RCX = model.RDI, model.RSI, model.RDX, model.RCX
NONCE = 0x0123456789abcdef
CHAIN_ID = struct.pack("<4Q", 1, 2, (1 << 64) - 1, 1 << 63)


def span(img, start):
    _, end = img.exact_fde(start)
    pos = img.offset(start)
    return img.blob[pos:pos+end-start]


def displacement(body, start, off):
    return start + off + 4 + struct.unpack_from("<i", body, off)[0]


def prepare(img, rows):
    require(img.relative()[0x64e0ad8] == 0x1536a90, "curve slot")
    img.exact_fde(0x1536a90)
    for row in rows:
        start = row["start"]
        require(img.relative()[row["slot"]] == start, "payload receiver slot")
        native = span(img, start)
        off = len(native) - 139
        require(native[off-1] == 0xe8, "direct call")
        child = displacement(native, start, off)
        helper = span(img, child)
        require(len(helper) == 584 and helper[28] == 0xe8 and
                displacement(helper, child, 29) == row["wrapper"], "EIP-712 wrapper")
        img.exact_fde(row["wrapper"])
        require(helper[80:82] == b"\xff\x15" and
                displacement(helper, child, 82) == 0x64e0ad8, "curve reference")
        row.update(end=start+len(native), child=child, child_sha256=sha(helper))
    require(len({r["child"] for r in rows}) == len({r["start"] for r in rows}) == 10,
            "ten separate children")


def replay(img, rows):
    cpu = model.Machine(img)
    mem = cpu.memory
    result = []
    for row in rows:
        i = row["index"]
        values = {k: TYPES[v][2] for k, v in row["fields"].items()}
        values.update(nonce=struct.pack("<Q", NONCE), hyperliquidChain=b"\x03")
        full = dict(values, payloadMultiSigUser=bytes([21])*20, outerSigner=bytes([41])*20)
        require(values.keys() == row["direct"].keys() and full.keys() == row["payload"].keys(),
                "field completeness")
        for flags in range(16):
            for mode in range(3):
                calls = []

                def recover(m):
                    calls.append(i)
                    r = m.regs
                    p = r[RDX]
                    require(r[RSI] == SIG and mem.bytes_at(p, 32) == CHAIN_ID,
                            "signature and chain id")
                    for k, value in full.items():
                        require(mem.bytes_at(p+row["payload"][k], len(value)) == value, k)
                    address = bytes([i if mode == 0 else 0])*20
                    reply = struct.pack("<QQ", 1, 0x24680) if mode == 1 else bytes([0])+address
                    mem.put_bytes(r[RDI], reply)

                mem.reset(0)
                mem.put_bytes(OUT, b"\xa5"*112)
                mem.put_bytes(ACT, CHAIN_ID)
                for k, value in values.items():
                    mem.put_bytes(ACT+row["direct"][k], value)
                mem.put_bytes(USER, full["payloadMultiSigUser"])
                mem.put_bytes(OUTER, full["outerSigner"])
                mem.write(CTX, 8, 1 << 63 if flags & 8 else 0)
                mem.write(CTX+8, 8, (1 << 64)-1)
                mem.write(CTX+16, 8, NONCE ^ (1 << 63 if flags & 4 else 0))
                mem.write(CTX+24, 1, 0xfe | ((flags >> 1) & 1))
                cpu.calls = {row["child"]: recover}
                cpu.run(row["start"], {RDI: OUT, RSI: ACT, RDX: 3 ^ (flags & 1),
                                       RCX: USER, 8: OUTER, 9: CTX}, (SIG,))
                tag = mem.read(OUT, 2)
                require(cpu.regs[model.RAX] == OUT, "return pointer")
                if flags:
                    expected = next(t for j, t in enumerate((147, 21, 96, 144)) if flags & (1 << j))
                    require(not calls and tag == expected and mem.bytes_at(OUT+2, 110) ==
                            b"\xa5"*110, "guard precedence and writes")
                    data = ""
                else:
                    require(calls == [i], "one recovery")
                    if mode == 1:
                        require(tag == 126, "recovery error")
                        data = f"{mem.read(OUT+8, 8):x}"
                    else:
                        require(tag == 418 and mem.read(OUT+2, 1) == 1, "Some")
                        data = mem.bytes_at(OUT+3, 20).hex()
                result.append(f"{i} {flags} {mode} {sum(calls)} {tag} {data}\n")
    return "".join(result).encode()


def compile_one(code):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as d:
        return build(Path(d), code)


def measure(elf, img, row):
    symtab = elf.get_section_by_name(".symtab")
    key = f"check_{row['index']}"
    sym, = [s for s in symtab.iter_symbols() if key+"17h" in s.name and s.name.count(key) == 2]
    section = elf.get_section(sym["st_shndx"])
    body = section.data()
    start = row["start"]
    native = span(img, start)
    require(sym["st_value"] == 0 and sym["st_info"]["type"] == "STT_FUNC" and
            section.name == ".text."+sym.name and sym["st_size"] == len(body) == len(native),
            "whole compiler function")
    r, = elf.get_section_by_name(".rela"+section.name).iter_relocations()
    callee = symtab.get_symbol(r["r_info_sym"])
    name = callee.name or elf.get_section(callee["st_shndx"]).name
    off = r["r_offset"]
    require(off == len(body)-139 and r["r_info_type"] == 4 and r["r_addend"] == -4 and
            callee["st_value"] == 0 and key+"7recover17h" in name, "symbol binding")
    fields = [dict(offset=off, width=4, symbol=name, kind=4, destination=row["child"], addend=-4)]
    check = compare(body, native, fields)
    require(check["relocation_qualified"] and place(body, start, fields) == native, "placement")
    require(place(body[:-1], start, fields) != native, "truncation")
    shifted = [dict(fields[0], destination=row["child"]+1)]
    require(place(body, start, shifted) != native, "shifted child")
    for idx in range(len(body)):
        if off <= idx < off+4:
            continue
        changed = bytearray(body)
        changed[idx] ^= 1
        require(not compare(changed, native, fields)["relocation_qualified"], "body mutation")
    return body, dict(**row, symbol=sym.name, source_body_sha256=sha(body),
                      target_body_sha256=sha(native), target_hex=native.hex(),
                      relocations=fields, comparison=check)


def run():
    compiler = subprocess.check_output(RUST[:2]+["-vV"], text=True)
    require("release: 1.95.0" in compiler and "LLVM version: 22.1.2" in compiler and
            "host: x86_64-unknown-linux-gnu" in compiler, "compiler")
    print(compiler.strip())
    data = model.BINARY.read_bytes()
    require(sha(data) == model.SHA256, "target")
    img = model.Image(data)
    print("Linux x86-64 #115", model.SHA256)
    rows = inputs()
    prepare(img, rows)
    expected = replay(img, rows)
    require(len(expected.splitlines()) == 480, "scenario count")
    print("480 static scenarios, 450 pre-recovery rejections", sha(expected))
    rust = source(rows)
    (ROOT / "work").mkdir(exist_ok=True)
    obj, output = compile_one(rust)
    require(output == expected and compile_one(rust) == (obj, output), "repeat build and replay")
    print("Two identical object builds, 480 Rust cases per build")
    records, code = [], bytearray()
    elf = ELFFile(BytesIO(obj))
    for row in rows:
        body, record = measure(elf, img, row)
        records.append(dict(record, source_offset=len(code)))
        code.extend(body)
        print(f"{row['index']:2} {row['start']:#x} -> {row['child']:#x} -> {row['wrapper']:#x} "
              f"{record['comparison']['raw_equal_bytes']}/{len(body)} raw, {len(body)} placed")
    require(len(code) == 3224, "family extent")
    total = sum(r["comparison"]["raw_equal_bytes"] for r in records)
    print(f"10 FDEs, {total}/3224 raw, 3184/3184 unmasked, 3224/3224 placed")
    print("Rejected 3184 byte changes, 10 shifted callees, 10 truncations")
    doc = dict(target_sha256=model.SHA256, compiler=compiler, rust=RUST+FLAGS, object_sha256=sha(obj),
               generated_rust_sha256=sha(rust.encode()), replay_sha256=sha(output), records=records)
    return {"records.json": json.dumps(doc, indent=2)+"\n", "rebuilt.hex": code.hex()+"\n"}


if __name__ == "__main__":
    for name, text in run().items():
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text, encoding="utf-8")
        require((HERE / name).read_text(encoding="utf-8") == text, "stale " + name)
        print(name, sha(text.encode()))
