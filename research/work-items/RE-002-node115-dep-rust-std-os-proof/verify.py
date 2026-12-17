"""Offline RE-002 replay. Run from repository root with Python assertions enabled."""
import hashlib
import io
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

BASE = 0x475b160
REV = "59807616e1fa2540724bfbac14d7976d7e4a3860"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = Path("artifacts/node/115/hl-node")
PACKET = Path(__file__).parent
RUST = ["rustc", "+1.95.0"]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def build():
    version = subprocess.check_output(RUST + ["-vV"], text=True)
    assert REV in version and "host: x86_64-unknown-linux-gnu" in version
    print(version.strip(), "capstone", cs.__version__, "pyelftools", elftools.__version__)
    root = Path(subprocess.check_output(RUST + ["--print", "sysroot"], text=True).strip())
    src = root / "lib/rustlib/src/rust"
    stream = src / "library/std/src/os/unix/net/stream.rs"
    lib, = (root / "lib/rustlib/x86_64-unknown-linux-gnu/lib").glob("libstd-*.rlib")
    for path, pin in [
        (stream, "aaeb8a11bc9ad71cca92fe33717795198beb58b0ccd27544482605fb8b678dcd"),
        (lib, "2f4c8945547a8487dd6a5bf38cd94167a3566876006b9abda7544ba9825b9a95"),
    ]:
        assert digest(path.read_bytes()) == pin
        print(path.name, pin)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        out = Path(tmp) / "pair.o"
        subprocess.run(RUST + ["--crate-type", "lib", "-O", "--emit=obj",
                               f"--remap-path-prefix={src}=/rustc/{REV}",
                               PACKET / "pair.rs", "-o", out], check=True)
        return ELFFile(io.BytesIO(out.read_bytes()))


blob = NODE.read_bytes()
assert digest(blob) == TARGET
print("RE-002 #3929 node115", TARGET)
node = ELFFile(io.BytesIO(blob))
assert b"rustc version 1.95.0 (59807616e 2026-04-14)" in node.get_section_by_name(".comment").data()
obj = build()


def read(addr, size):
    off, = node.address_offsets(addr, size)
    return blob[off:off + size]


def pc(addr):
    return addr + 4 + struct.unpack("<i", read(addr, 4))[0]


def writer(addr, kind, dest):
    section = node.get_section_by_name(".rela.plt" if kind == 7 else ".rela.dyn")
    r, = (r for r in section.iter_relocations() if r["r_offset"] == addr)
    assert r["r_info_type"] == kind
    if kind == 8:
        assert r["r_info_sym"] == 0 and r["r_addend"] == dest
    else:
        sym = node.get_section(section["sh_link"]).get_symbol(r["r_info_sym"])
        assert sym.name == dest and r["r_addend"] == 0


def referent(relocs, r):
    sym = obj.get_section(relocs["sh_link"]).get_symbol(r["r_info_sym"])
    assert sym["st_value"] == 0
    return sym.name, obj.get_section(sym["st_shndx"]) if sym["st_shndx"] != "SHN_UNDEF" else None


# Check linked layout independently of the displacement bytes in the target body.
imports = {"socketpair": 0x64eb078, "__errno_location": 0x64dffc8, "close": 0x64dfe78}
for name, slot in imports.items():
    writer(slot, 6, name)
plt = 0x63f0a50
assert read(plt, 2) == b"\xff\x25"
writer(pc(plt + 2), 7, "_Unwind_Resume")
writer(0x64df770, 8, 0x1680bd0)
assert digest(read(0x1680bd0, 52)) == "6dc901ad3d8318c0ad4ea63c6cbcfbc96ed76f5d1a86ff705ecf54d6cf04c7b2"
print("expect_failed candidate GOT -> 0x1680bd0; PLT ->", hex(pc(plt + 2)))


def data_address(section):
    if section.name == ".rodata.cst8":
        assert section.data() == read(0x458e10, 8) == b"fd != -1"
        return 0x458e10
    assert section.name.startswith(".data.rel.ro.")
    relocs = obj.get_section_by_name(".rela" + section.name)
    r, = relocs.iter_relocations()
    assert (r["r_offset"], r["r_info_type"], r["r_addend"]) == (0, 1, 0)
    _, filename = referent(relocs, r)
    writer(0x6496020, 8, 0x43d19d)
    assert section.data() == read(0x6496020, 24)
    length, line, col = struct.unpack_from("<QII", section.data(), 8)
    assert (length, line, col) == (85, 707, 61)
    path = f"/rustc/{REV}/library/std/src/os/unix/net/stream.rs".encode()
    assert filename.data()[:length] == read(0x43d19d, length) == path
    return 0x6496020


raw = obj.get_section_by_name(".text.pair").data()
linked = bytearray(raw)
fields = set()
relocs = obj.get_section_by_name(".rela.text.pair")
for r in relocs.iter_relocations():
    offset, kind = r["r_offset"], r["r_info_type"]
    assert r["r_addend"] == -4
    name, section = referent(relocs, r)
    if kind == 2:
        dest = data_address(section)
        name = section.name.split("..")[0]
    elif kind == 4:
        assert name == "_Unwind_Resume"
        dest = plt
    else:
        assert kind == 9
        dest = 0x64df770 if name == "_RNvNtCsgEmfK2I1SDS_4core6option13expect_failed" else imports[name]
    struct.pack_into("<i", linked, offset, dest - (BASE + offset + 4))
    fields.update(range(offset, offset + 4))
    print(hex(offset), kind, name, hex(dest))
assert len(fields) == 40 and len(raw) == 175

# Native direct caller supplies SOCK_STREAM and tests the Result tag.
assert read(0x5cfcecd, 6) == bytes.fromhex("be01000000e8")
assert pc(0x5cfced3) == BASE and read(0x5cfced7, 4) == bytes.fromhex("833c2401")
print("caller 0x5cfced2 ->", hex(BASE), "kind 1")

frames = subprocess.check_output(["readelf", "-wf", NODE])
assert b"0061f0ac 000000000000002c 00288984 FDE cie=0039672c pc=000000000475b160..000000000475b20f" in frames
fde = node.get_section_by_name(".eh_frame")["sh_addr"] + 0x61f0ac
assert pc(fde + 8) - 4 == BASE and read(fde + 16, 1) == b"\x04"
lsda = pc(fde + 17) - 4
table = obj.get_section_by_name(".gcc_except_table.pair").data()
assert lsda == 0x34d5fc and len(table) == 20
body = read(BASE, len(raw))
cleanup = read(lsda, len(table))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def check(code, actions):
    ins = list(md.disasm(code, BASE))
    assert sum(i.size for i in ins) == len(raw)
    branches = [(i.address - BASE, i.operands[0].imm - BASE) for i in ins if i.group(cs.CS_GRP_JUMP)]
    assert branches == [(43, 72), (51, 104), (60, 129), (70, 92)]
    assert code == linked
    assert actions == table
    return len(ins), branches


print("instructions, branches", check(body, cleanup))
print("body", digest(body), "raw differences", sum(a != b for a, b in zip(raw, body)),
      "nonreloc equal", len(raw) - len(fields), "linked equal", len(body))
print("stream.rs:707:61 LSDA", hex(lsda), cleanup.hex())
for label, index, pos in [("branch", 0, 44), ("close displacement", 0, 0xa3), ("landing pad", 1, 12)]:
    inputs = [bytearray(body), bytearray(cleanup)]
    inputs[index][pos] ^= 1
    try:
        check(*inputs)
    except AssertionError:
        print("rejected", label, hex(pos))
    else:
        raise AssertionError(label)
