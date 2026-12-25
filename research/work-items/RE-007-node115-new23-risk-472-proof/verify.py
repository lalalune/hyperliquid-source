"""Offline RE-007 #3916. Run from repository root with assertions enabled."""
import hashlib
import io
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
node = Path("artifacts/node/115/hl-node")
src = Path("src/node115-risk-spot-price-route")
digest = hashlib.sha256(node.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest, "capstone", cs.__version__)
elf = ELFFile(node.open("rb"))
assert elf["e_machine"] == "EM_X86_64"
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
route, combine = 0x3bf61d0, 0x3c201e0


def read(va, n):
    elf.stream.seek(next(elf.address_offsets(va, n)))
    return elf.stream.read(n)


def run(*args):
    return subprocess.check_output(args, text=True)


def decode(body, va):
    ins = {i.address: i for i in decoder.disasm(body, va)}
    assert sum(i.size for i in ins.values()) == len(body)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            dest = i.operands[0].imm
            assert dest in ins or (i.address, dest) == (0x3bf64ab, combine)
    return ins


def window(va, size, fde):
    length, back, delta, extent = struct.unpack("<IIiI", read(fde, 16))
    assert length >= 12 and fde + 4 - back == 0xca6ed8
    assert (fde + 8 + delta, extent) == (va, size)
    body = read(va, size)
    ins = decode(body, va)
    print("FDE", hex(fde), hex(va), size, "instructions", len(ins))
    for addr, i in ins.items():
        if (0x3bf6471 <= addr <= 0x3bf649a or addr in
            (0x3bf639a, 0x3bf6415, 0x3bf64ab, 0x3c201f6, 0x3c20209,
             0x3c20210, 0x3c20215, 0x3c20219, 0x3c2022c, 0x3c2030f,
             0x3c20330, 0x3c20338, 0x3c2035e, 0x3c20365)):
            print(hex(addr), i.bytes.hex(), i.mnemonic, i.op_str)
    return body


def build(out):
    version = run("rustc", "+1.95.0", "-vV")
    assert "host: x86_64-unknown-linux-gnu" in version
    print(version.splitlines()[0])
    flags = ["--manifest-path", src / "Cargo.toml", "--locked", "--offline",
             "--release", "-j2", "--target-dir", out, "--bin", "risk_spot_price_route"]
    tests = run("cargo", "+1.95.0", "test", *flags, "-q", "--", "--test-threads=1",
                "--format=pretty")
    assert "6 passed; 0 failed" in tests
    print(tests.split(" finished in")[0].strip())
    run("cargo", "+1.95.0", "rustc", *flags, "-q", "--", "--emit=obj")
    obj, = Path(out).glob("release/deps/risk_spot_price_route-*.o")
    return ELFFile(io.BytesIO(obj.read_bytes()))


def section(name):
    fn, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
           if s["st_info"]["type"] == "STT_FUNC" and name in s.name]
    sec = obj.get_section(fn["st_shndx"])
    assert fn["st_value"] == 0 and fn["st_size"] == sec.data_size
    return sec


def compare(sec, native, va, destinations, differences):
    code = sec.data()
    assert len(code) == len(native)
    print(sec.name, code.hex())
    rels = obj.get_section_by_name(".rela" + sec.name)
    symbols = obj.get_section(rels["sh_link"])
    mask = set()
    for rel, dest in zip(rels.iter_relocations(), destinations, strict=True):
        off, typ = rel["r_offset"], rel["r_info_type"]
        symbol = symbols.get_symbol(rel["r_info_sym"])
        label = symbol.name or obj.get_section(symbol["st_shndx"]).name
        assert rel["r_addend"] == -4 and typ in (2, 4, 9)
        assert va + off + 4 + struct.unpack_from("<i", native, off)[0] == dest
        if dest == combine:
            assert (off, typ, code[off-1]) == (732, 4, 0xe9)
            assert obj.get_section(symbol["st_shndx"]).name == product.name
        elif dest == 0x64e4e90:
            assert typ == 9 and "5price17" in label
        elif dest in (0x64df830, 0x64df620):
            assert typ == 9 and ("unwrap_failed" if dest == 0x64df830 else "panic_bounds_check") in label
        elif typ == 4:
            assert ("4hash17" if dest == 0x47172c0 else "get_index_of") in label
        else:
            assert typ == 2 and label.startswith(".data.rel.ro")
        mask.update(range(off, off+4))
        print(off, {2:"PC32", 4:"PLT32", 9:"GOTPCREL"}[typ], "-4", label, "->", hex(dest))
    delta = [j for j, (a, b) in enumerate(zip(code, native)) if a != b]
    assert [j for j in delta if j not in mask] == differences
    print("raw", len(code)-len(delta), "/", len(code), "mask", len(mask), "residual", differences)
    for i, j in zip(decoder.disasm(code, va), decoder.disasm(native, va), strict=True):
        assert (i.address, i.size, i.mnemonic) == (j.address, j.size, j.mnemonic)
        if any(i.address <= va+d < i.address+i.size for d in differences):
            assert i.op_str.replace("r8", "_").replace("r9", "r8").replace("_", "r9") == j.op_str
    return code, mask


dynamic = run("readelf", "-rW", node)
for slot, target in [(0x64e78d0, route), (0x64e4e90, 0x3c11570),
                     (0x64df830, 0x1680c10), (0x64df620, 0x1680cbf),
                     (0x6476a48, 0x432b6f)]:
    assert re.search(fr"^{slot:016x} +0+8 +R_X86_64_RELATIVE +{target:x}$", dynamic, re.M)
    print("RELATIVE", hex(slot), hex(target))
assert read(0x432b6f, 19) == b"l1/src/spot_meta.rs"
assert struct.unpack("<QQII", read(0x6476a48, 24)) == (0, 19, 1206, 57)
print("scale failure spot_meta.rs:1206:57")
caller = window(route, 836, 0xe4f88c)
callee = window(combine, 421, 0xe51910)
with tempfile.TemporaryDirectory(dir="work") as out:
    obj = build(out)
product = section("7combine17")
reader = section("5route17")
compare(reader, caller, route, [0x47172c0, 0x3ed2180]*2 +
        [0x47172c0, 0x3ed2b10, 0x64e4e90, 0x64e4e90, combine, 0x64768d8, 0x64df830] +
        [0x6476678, 0x64df620]*2 + [0x6493b30, 0x64df620]*2,
        [447,451,464,476,481,607,623,624,628,629,633,642,648])
code, mask = compare(product, callee, combine,
                     [0x6476a48,0x64df830,0x64768d8,0x64df830,0x6476678,0x64df620], [])


def check_edge(a, b):
    decode(a, route)
    assert all(x == y for k, (x, y) in enumerate(zip(code, b, strict=True)) if k not in mask)


check_edge(caller, callee)
assert callee[0x185:0x187] == bytes.fromhex("0f81")
for label, part, offset in [("tail destination", 0, 732), ("retry JNO to JO", 1, 0x186)]:
    bad = [bytearray(caller), bytearray(callee)]
    bad[part][offset] ^= 1
    try:
        check_edge(*bad)
    except AssertionError:
        print("rejected", label)
    else:
        raise ValueError(label)
