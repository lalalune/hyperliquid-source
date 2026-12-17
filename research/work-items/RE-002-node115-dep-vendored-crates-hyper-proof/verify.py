"""Offline, repository root. No target execution."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tarfile
import tomllib

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("enable assertions")
parser = argparse.ArgumentParser()
parser.add_argument("--archives", type=Path)
args = parser.parse_args()
packet = Path(__file__).parent
items = packet.parent
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(target.open("rb"))
assert elf["e_machine"] == "EM_X86_64" and elf.elfclass == 64


def read(section, a, n):
    s = elf.get_section_by_name(section)
    off = a - s["sh_addr"]
    assert 0 <= off <= s["sh_size"] - n
    i = s["sh_offset"] + off
    return data[i:i+n]


inv = json.loads((items/"RE-002-node115-vendor-inventory/inventory.json").read_text())
facts = json.loads((items/"RE-002-build-provenance/provenance-115.json").read_text())["facts"]
row, = [r for r in inv["vendored"] if r["directory"] == "hyper"]
fact, = [r for r in facts if r["key"] == "crate.z_vendor_dir" and r["value"]["dir"] == "hyper"]
assert row["version_in_path"] is fact["value"]["version_in_path"] is None
prefix = b"z_vendor/hyper/"
paths = sorted(set(re.findall(prefix + rb"(src/[\w/]+\.rs)", data)))
assert [p.decode() for p in paths] == row["source_files"]
assert data.count(prefix) == fact["evidence"]["occurrences"] == 149
assert data.index(prefix) == int(fact["evidence"]["file_offset"], 16)
print("vendor", hex(data.index(prefix)), data.count(prefix), len(paths), "files")

dwarf = elf.get_dwarf_info()
eh = dwarf.eh_frame_sec
frames = CallFrameInfo(eh.stream, eh.size, eh.address, dwarf.structs, for_eh_frame=True)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}
bodies = {}
for start, fde, size in [(0x2ae1360, 0x117c350, 801), (0x2e6b8b0, 0x11b4f50, 394),
                         (0x2e75c10, 0x11b6424, 103), (0x2e415a0, 0xd9940c, 181)]:
    entry = frames._parse_entry_at(fde - eh.address)
    assert (entry["initial_location"], entry["address_range"]) == (start, size)
    body = bodies[start] = read(".text", start, size)
    decoded = list(md.disasm(body, start))
    assert sum(i.size for i in decoded) == size
    ins.update((i.address, i) for i in decoded)
    print("FDE", hex(fde), hex(start), size, hashlib.sha256(body).hexdigest())

rela = {a: (info, p) for a, info, p in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data())}


def check(a, mnemonic, operands):
    i = ins[a]
    assert (i.mnemonic, i.op_str) == (mnemonic, operands), (hex(a), i.mnemonic, i.op_str)


def ref(i):
    op = i.operands[-1]
    if op.type == cs.CS_OP_IMM:
        return op.imm
    assert op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
    return i.address + i.size + op.mem.disp


def edge(a, mnemonic, dest, binding=None):
    i = ins[a]
    assert i.mnemonic == mnemonic and ref(i) == dest, hex(a)
    if mnemonic.startswith("j"):
        assert dest in ins and a + i.size in ins
    if binding is not None:
        info, addend = rela[dest]
        if isinstance(binding, str):
            assert info & 0xffffffff == 6 and addend == 0
            assert elf.get_section_by_name(".dynsym").get_symbol(info >> 32).name == binding
        else:
            assert (info, addend) == (8, binding)
    print(hex(a), i.bytes.hex(), mnemonic, hex(dest),
          hex(binding) if isinstance(binding, int) else binding or "-")


def location(a, reg, slot, path, line, col):
    edge(a, "lea", slot)
    assert ins[a].reg_name(ins[a].operands[0].reg) == reg
    info, ptr = rela[slot]
    n, l, c = struct.unpack("<QII", read(".data.rel.ro", slot+8, 16))
    assert info == 8 and (l, c) == (line, col)
    assert read(".rodata", ptr, n) == b"/home/ubuntu/hl/code_Mainnet/" + prefix + b"src/" + path.encode()
    print("RELATIVE", hex(ptr), path, l, c)


check(0x2ae1371, "movzx", "eax, byte ptr [rdi + 0x278]")
edge(0x2ae1378, "lea", 0x60408c)
check(0x2ae137f, "movsxd", "rax, dword ptr [rcx + rax*4]")
check(0x2ae1383, "add", "rax, rcx")
check(0x2ae1386, "jmp", "rax")
assert 0x60408c + struct.unpack("<i", read(".rodata", 0x60408c, 4))[0] == 0x2ae1388
check(0x2ae1392, "lea", "rsi, [rbx + 0xa0]")
check(0x2ae1399, "mov", "qword ptr [rsp + 0x1b8], rsi")
edge(0x2ae13a4, "call", 0x2e70d80)
check(0x2ae13a9, "cmp", "dword ptr [rsp], 1")
edge(0x2ae13ad, "je", 0x2ae15fa)
check(0x2ae13b3, "mov", "esi, dword ptr [rsp + 4]")
edge(0x2ae13ba, "call", 0x2e6b8b0)
check(0x2ae13bf, "cmp", "qword ptr [rsp], 2")
edge(0x2ae13c4, "je", 0x2ae1609)
check(0x2ae15fa, "mov", "rdi, qword ptr [rsp + 8]")
edge(0x2ae15ff, "call", 0x2e738b0)
check(0x2ae1604, "mov", "rsi, rax")
edge(0x2ae1607, "jmp", 0x2ae160e)
check(0x2ae1609, "mov", "rsi, qword ptr [rsp + 8]")
check(0x2ae160e, "lea", "rdi, [rsp + 0x1b8]")
edge(0x2ae1616, "call", 0x2e75c10)
check(0x2ae161b, "ud2", "")

check(0x2e6b8bb, "mov", "dword ptr [rsp + 8], 1")
check(0x2e6b8c3, "lea", "rdx, [rsp + 8]")
check(0x2e6b8c8, "mov", "esi, 0x5421")
edge(0x2e6b8d1, "call", 0x64e89d8, "ioctl")
edge(0x2e6b8da, "je", 0x2e6b915)
location(0x2e6b8dc, "rdx", 0x6456bc0, "server/tcp.rs", 131, 24)
edge(0x2e6b8ea, "call", 0x64e89e0, 0x5ce0090)
edge(0x2e6b900, "call", 0x2e738b0)
edge(0x2e6b915, "call", 0x64dffc8, "__errno_location")
edge(0x2e6b925, "call", 0x2e738b0)
edge(0x2e6b937, "call", 0x64dfe78, "close")
for a in (0x2e6b909, 0x2e6b92e):
    check(a, "mov", "qword ptr [rbx], 2")

edge(0x2e75c1f, "lea", 0x2e74700)
edge(0x2e75c35, "mov", 0x64e70b8, 0x2e725e0)
edge(0x2e75c41, "lea", 0x436b2e)
fmt = read(".rodata", 0x436b2e, 24)
assert fmt == b"\x11error binding to \xc0\x02: \xc0\x00"
print("format", fmt.hex())
location(0x2e75c48, "rdx", 0x6458fe0, "server/server.rs", 81, 13)
edge(0x2e75c54, "call", 0x64df6b8, 0x1680e80)
check(0x2e75c5a, "ud2", "")
edge(0x2e75c64, "call", 0x2e75650)
edge(0x2e75c6c, "call", 0x63f0a50)
edge(0x2e75c71, "call", 0x64df4c0, 0x1680cab)

check(0x2e415a9, "sub", "rbx, qword ptr [rdi + 0x18]")
edge(0x2e415ad, "jb", 0x2e4163b)
edge(0x2e4162b, "call", 0x2517130)
check(0x2e41630, "add", "rax, rbx")
edge(0x2e41633, "jb", 0x2e41648)
location(0x2e4163b, "rdi", 0x6451da0, "proto/h1/io.rs", 524, 9)
edge(0x2e41642, "call", 0x64df848, 0x1681e40)
location(0x2e41648, "rdi", 0x6453028, "proto/h1/io.rs", 632, 9)
edge(0x2e4164f, "call", 0x64df520, 0x1681da0)

# Redirect the first real conditional branch to the other valid error block.
site = 0x2ae13ad
original = ins[site]
bad = original.bytes[:2] + struct.pack("<i", 0x2ae1609-site-original.size)
ins[site] = next(md.disasm(bad, site))
assert ref(ins[site]) == 0x2ae1609
try:
    edge(site, "je", 0x2ae15fa)
except AssertionError:
    print("rejected redirected JE", bad.hex())
else:
    raise AssertionError("accepted corrupted branch")
finally:
    ins[site] = original

rust = ["rustc", "+1.95.0"]
print(subprocess.check_output(rust + ["-V"], text=True).strip())
obj = Path("work/hyper-bind-proof.o")
subprocess.run(rust + ["--edition", "2021", "--crate-type", "lib", "-O",
                       "-C", "overflow-checks=yes", "--emit=obj", str(packet/"bind.rs"),
                       "-o", str(obj)], check=True)
model = ELFFile(obj.open("rb"))
code = model.get_section_by_name(".text.unlikely.bind_failed").data()
relocs = model.get_section_by_name(".rela.text.unlikely.bind_failed")
symbols = model.get_section(relocs["sh_link"])
fields = {r["r_offset"]: r for r in relocs.iter_relocations()}
r = fields[0x37]
assert r["r_info_type"] == 2 and r["r_addend"] == -4
sym = symbols.get_symbol(r["r_info_sym"])
off = sym["st_value"]
assert model.get_section(sym["st_shndx"]).data()[off:off+len(fmt)] == fmt
assert symbols.get_symbol(fields[0x49]["r_info_sym"]).name.endswith("panic_fmt")
print("model format PC32 +0x37, panic_fmt GOTPCREL +0x49")
assert fields[0x49]["r_info_type"] == 9
print("model/target lengths", len(code), len(bodies[0x2e75c10]), "format equal")
assert len(code) != len(bodies[0x2e75c10])

if args.archives:
    harness = items/"RE-002-i3929-h2-hyper-vendor-wave2/harness"
    probes = [
        ("server/server.rs", 'panic!("error binding to {}: {}", addr, e);'),
        ("server/tcp.rs", "let listener = TcpListener::from_std(std_listener)"),
        ("proto/h1/io.rs", "self.bytes.as_ref().len() - self.pos"),
        ("proto/h1/io.rs", "self.headers.remaining() + self.queue.remaining()"),
    ]
    for patch in (16, 29, 32):
        version = f"0.14.{patch}"
        lock = tomllib.loads((harness/f"w_h14{patch}/Cargo.lock").read_text())
        pin, = [p for p in lock["package"] if p["name"] == "hyper" and p["version"] == version]
        archive = args.archives/f"{patch}.crate"
        sha = hashlib.sha256(archive.read_bytes()).hexdigest()
        assert sha == pin["checksum"]
        coords = []
        with tarfile.open(archive) as tar:
            for path, token in probes:
                lines = tar.extractfile(f"hyper-{version}/src/{path}").read().decode().splitlines()
                line, = [n for n, text in enumerate(lines, 1) if token in text]
                coords.append(line)
        print(version, sha, coords)
        assert (coords == [81, 131, 524, 632]) == (patch == 29)
