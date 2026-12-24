"""Static replay of the #115 Unix clock cleanup edge. Run from repo root."""
import hashlib
import io
import re
import struct
import subprocess
import sys
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("Run without -O")


def run(*args):
    return subprocess.check_output(args)


def digest(data):
    return hashlib.sha256(data).hexdigest()


node = Path("artifacts/node/115/hl-node")
target = node.read_bytes()
assert digest(target) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
elf = ELFFile(io.BytesIO(target))
assert elf["e_machine"] == "EM_X86_64"
print("node115", digest(target))
print(sys.version.split()[0], capstone.__version__, elftools.__version__,
      run("readelf", "-v").decode().splitlines()[0])
libdir = Path(run("rustc", "+1.95.0", "--print", "target-libdir").decode().strip())
archive = libdir / "libstd-d1237ef7159db0a2.rlib"
assert digest(archive.read_bytes()) == "2f4c8945547a8487dd6a5bf38cd94167a3566876006b9abda7544ba9825b9a95"
member, = [n for n in run("ar", "t", archive).splitlines() if n.endswith(b".o")]
raw = run("ar", "p", archive, member)
obj = ELFFile(io.BytesIO(raw))
assert obj["e_type"] == "ET_REL"
print(archive.name, member.decode(), digest(raw))
sym = obj.get_section_by_name(".symtab")
name = "_RNvMNtNtNtNtCsjrHSEGnQ3l9_3std3sys3pal4unix4timeNtB2_8Timespec3now"
base = 0x5c842e0
body = obj.get_section_by_name(".text." + name).data()
assert len(body) == 201
print(name, body.hex())


def read(va, size):
    off, = elf.address_offsets(va, size)
    return target[off:off+size]


def relocs(section):
    for r in obj.get_section_by_name(".rela" + section).iter_relocations():
        s = sym.get_symbol(r["r_info_sym"])
        assert s["st_value"] == 0
        label = s.name or obj.get_section(s["st_shndx"]).name
        yield r["r_offset"], r["r_info_type"], label, r["r_addend"]


relative = {}
imports = {}
for line in run("readelf", "-Wr", node).decode().splitlines():
    fields = line.split()
    if len(fields) < 4:
        continue
    if fields[2] == "R_X86_64_RELATIVE":
        relative[int(fields[0], 16)] = int(fields[3], 16)
    elif fields[2] in ("R_X86_64_GLOB_DAT", "R_X86_64_JUMP_SLOT"):
        imports[fields[2], fields[4]] = int(fields[0], 16)


def unique(section, pattern):
    sec = elf.get_section_by_name(section)
    data = sec.data()
    i = data.index(pattern)
    assert data.find(pattern, i+1) < 0
    return sec["sh_addr"] + i


def rip(va):
    return va + struct.unpack("<i", read(va, 4))[0]


needs = {aux.name: lib.name for lib, auxs in elf.get_section_by_name(".gnu.version_r").iter_versions()
         for aux in auxs}
assert needs["GCC_3.0"] == "libgcc_s.so.1"
assert needs["GLIBC_2.17"] == needs["GLIBC_2.2.5"] == "libc.so.6"
print("libgcc_s.so.1 _Unwind_Resume@GCC_3.0 JUMP_SLOT")
slot = imports["R_X86_64_JUMP_SLOT", "_Unwind_Resume@GCC_3.0"]
plt = elf.get_section_by_name(".plt")
resume, = [pc for pc in range(plt["sh_addr"], plt["sh_addr"] + plt["sh_size"], 16)
           if read(pc, 2) == b"\xff\x25" and rip(pc+2)+4 == slot]
print("Resume PLT", hex(resume), read(resume, 16).hex(), "slot", hex(slot))
bindings = {"_Unwind_Resume": resume}
for api in ("clock_gettime@GLIBC_2.17", "__errno_location@GLIBC_2.2.5"):
    bindings[api.split("@")[0]] = imports["R_X86_64_GLOB_DAT", api]
    print(api, hex(bindings[api.split("@")[0]]))

# Independent code placements from the registered helper windows.
helpers = {"13unwrap_failed": 0x1680c30, "16panic_in_cleanup": 0x1680cab,
           "13drop_in_place": 0x5c74b90, "5Debug3fmt": 0x5ca5610,
           "rust_eh_personality": 0x5cad7b0}
rows = {}
with open("docs/PROGRESS.md") as progress:
    for line in progress:
        match = re.search(r"\x600x([a-f0-9]+)\.\.0x([a-f0-9]+)", line)
        if match and int(match[1], 16) in helpers.values():
            rows[int(match[1], 16)] = line
for key, va in helpers.items():
    assert key in rows[va] and "100.00%" in rows[va]
    print("peer", hex(va), rows[va].split("]")[0][3:])
    if key in ("13unwrap_failed", "16panic_in_cleanup"):
        got, = [p for p, v in relative.items() if v == va]
        bindings[key] = got
    else:
        bindings[key] = va


def helper(label):
    key, = [key for key in helpers if key in label]
    assert label.removeprefix(".text.") in rows[helpers[key]]
    return bindings[key]

def locate(label):
    if label in bindings:
        return bindings[label]
    if label.startswith(".rodata"):
        data = obj.get_section_by_name(label).data()
        prefix = b""
        if label.endswith(".154"):
            prefix = b"".join(obj.get_section_by_name(label[:-3]+str(i)).data()
                              for i in (149, 150, 153))
        bindings[label] = unique(".rodata", prefix + data) + len(prefix)
        return bindings[label]
    if not label.startswith(".data.rel.ro"):
        return helper(label)
    data = obj.get_section_by_name(label).data()
    refs = {}
    for off, kind, ref, add in relocs(label):
        assert kind == 1 and data[off:off+8] == bytes(8)
        if ref == ".rodata.str1.1":
            path = obj.get_section_by_name(ref).data()[add:].split(b"\0")[0]
            assert path == b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sys/pal/unix/time.rs"
            ptr = unique(".rodata", path + b"\0")
        else:
            assert add == 0
            ptr = locate(ref)
        refs[off] = ptr
    section = elf.get_section_by_name(".data.rel.ro")
    candidates = []
    for p, value in relative.items():
        if value != refs[0] or not 0 <= p-section["sh_addr"] <= section["sh_size"]-len(data):
            continue
        if all(relative.get(p+i) == v for i, v in refs.items()) and read(p, len(data)) == data:
            candidates.append(p)
    addr, = candidates
    bindings[label] = addr
    print("relro", hex(addr), data.hex(), [(i, hex(v)) for i, v in refs.items()])
    return addr


# Compare the actual RELA expressions, without altering either input.
def check(code, verbose=False):
    cursor = differences = count = 0
    for i, kind, label, addend in relocs(".text." + name):
        count += 1
        assert kind in (2, 4, 9) and addend == -4
        assert code[cursor:i] == body[cursor:i] and body[i:i+4] == bytes(4)
        dest = locate(label)
        expected = struct.pack("<i", dest + addend - (base+i))
        assert code[i:i+4] == expected, (i, label)
        differences += sum(b != 0 for b in expected)
        if verbose:
            print(hex(i), {2:"PC32", 4:"PLT32", 9:"GOTPCREL"}[kind],
                  label, addend, hex(dest), expected.hex())
        cursor = i+4
    assert count == 16 and code[cursor:] == body[cursor:] and differences == 52


code = read(base, len(body))
check(code, True)
print("raw 149/201, compared 201/201")
fde = 0x13cc9e0
cie = fde + 4 - int.from_bytes(read(fde+4, 4), "little")
assert cie == 0x103d604 and read(cie+8, 11) == bytes.fromhex("017a504c5200017810079b")
assert relative[rip(cie+19)] == helpers["rust_eh_personality"]
assert read(cie+23, 2) == b"\x1b\x1b"
assert rip(fde+8) == base and read(fde+12, 5) == struct.pack("<IB", len(body), 4)
lsda = rip(fde+17)
table = obj.get_section_by_name(".gcc_except_table." + name).data()
print("CIE FDE LSDA", hex(cie), hex(fde), hex(lsda), table.hex())
assert len(table) == 40 and read(lsda, len(table)) == table

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ins = {i.address:i for i in md.disasm(code, 0)}
assert sum(i.size for i in ins.values()) == len(code)
assert table[:2] == b"\xff\x9b" and table[3] == 1
stream = iter(table[5:5+table[4]])


def uleb():
    value = shift = 0
    while True:
        b = next(stream)
        value |= (b & 127) << shift
        if b < 128:
            return value
        shift += 7


calls = [(uleb(), uleb(), uleb(), uleb()) for _ in range(5)]
assert next(stream, None) is None
assert calls == [(59, 36, 175, 0), (117, 36, 155, 0), (158, 9, 169, 1),
                 (178, 9, 195, 1), (187, 14, 0, 0)]
for (start, size, pad, action), pcs in zip(calls, [[0x59], [0x93], [0xa2], [0xb6], [0xbe, 0xc3]], strict=True):
    print("LSDA", hex(start), hex(start+size), hex(pad), action)
    assert start in ins and pad in ins
    assert [pc for pc, i in ins.items() if start <= pc < start+size and i.mnemonic == "call"] == pcs
for pad in (0x9b, 0xaf):
    assert ins[pad].op_str == "rbx, rax" and ins[pad+7].mnemonic == "call"
assert ins[0xa7].mnemonic == "jmp" and ins[0xa7].op_str == "0xbb"
assert ins[0xbb].op_str == "rdi, rbx" and ins[0xbe].mnemonic == "call"
# Decode from an independent FDE start through the incoming call.
assert rip(0x1049428+8) == 0x14e5ac0
xref = list(md.disasm(read(0x14e5ac0, 0x36), 0x14e5ac0))
assert xref[-2].op_str == "edi, 1"
assert xref[-1].address == 0x14e5af1 and xref[-1].mnemonic == "call"
assert int(xref[-1].op_str, 16) == base
print("incoming", hex(xref[-1].address), xref[-1].bytes.hex(), hex(base))
for offset in (0xbf, 0x86, 0x9b):
    corrupt = bytearray(code)
    corrupt[offset] ^= 1
    try:
        check(corrupt)
    except AssertionError:
        print("rejected bit flip", hex(offset))
    else:
        raise AssertionError("accepted corrupt caller")
