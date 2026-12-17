# SPDX-License-Identifier: MIT
"""Run from the repository root. Only independently built tests execute."""
import hashlib
import io
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")
P = Path(__file__).resolve().parent
B = Path("artifacts/node/115/hl-node").read_bytes()
sha = lambda data: hashlib.sha256(data).hexdigest()
assert sha(B) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-007 #3920 node115", sha(B), "capstone", capstone.__version__, "pyelftools", elftools.__version__)
elf = ELFFile(io.BytesIO(B))
loads = [(s["p_vaddr"], s["p_offset"], s["p_filesz"]) for s in elf.iter_segments()
         if s["p_type"] == "PT_LOAD"]


def read(a, n):
    off, = [o+a-v for v, o, size in loads if v <= a and a+n <= v+size]
    return B[off:off+n]


rela = elf.get_section_by_name(".rela.dyn").data()
relative = {a: v for a, t, v in struct.iter_unpack("<QQq", rela) if t == 8}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
A, Z = 0x2c03530, 0x54f3710
frames = {A: 0x1189088, Z: 0x13551e4, 0x2c36770: 0x118b954,
          0x557d820: 0x135a2fc, 0x557d9f0: 0x135a350,
          0x2c343b0: 0x118b890, 0x55788e0: 0x135a174, 0x557ac40: 0x135a1c8}


def frame(a):
    f = frames[a]
    size, back, delta, length, aug, lsda = struct.unpack("<IIiIBi", read(f, 21))
    assert f+4-back == 0x103d604 and f+8+delta == a and aug == 4
    return length, read(f+21, size-17), f+17+lsda


# zPLR with pcrel sdata4 LSDA and FDE encodings.
assert read(0x103d604+8, 5) == b"\x01zPLR" and read(0x103d604+23, 2) == b"\x1b\x1b"
assert frame(A)[1] == frame(Z)[1]
for a in [A, Z]:
    n, _, lsda = frame(a)
    assert n == 622 and read(lsda, 5) == bytes.fromhex("ff9b1d0116")
    # ULEB call-site entries (start, length, landing pad, action).
    stream = io.BytesIO(read(lsda+5, 22))

    def leb():
        value = shift = 0
        while True:
            b = stream.read(1)[0]
            value |= (b & 127) << shift
            if b < 128:
                return value
            shift += 7

    assert [[leb() for _ in range(4)] for _ in range(4)] == [
        [0, 0x22c, 0, 0], [0x22c, 37, 0x253, 0],
        [0x256, 10, 0x268, 1], [0x260, 14, 0, 0]]
    assert stream.tell() == 22


def decode(a):
    n = frame(a)[0]
    code = {i.address-a: i for i in md.disasm(read(a, n), a)}
    assert sum(i.size for i in code.values()) == n
    return code


def direct(i, dest):
    assert i.mnemonic == "call" and i.op_str == hex(dest)


for reg, submit, guard, ptr, site in [
        (0x2c36770, 0x2c343b0, A, 0x7c8, 0xfbb),
        (0x557d820, 0x55788e0, Z, 0x1338, 0xfa7),
        (0x557d9f0, 0x557ac40, Z, 0x7c8, 0xfa7)]:
    r, s = decode(reg), decode(submit)
    direct(r[0x108], submit)
    direct(s[site], guard)
    for off in (ptr, ptr+8):
        assert any(f"[rsi + {off:#x}]" in i.op_str for x, i in r.items() if x < 0x45)
    base = "r15" if guard == A else "r12"
    for x, dst, off in [(0xf7f if guard == A else 0xf6e, "rsi", ptr),
                        (0xf86 if guard == A else 0xf76, "rdx", ptr+8)]:
        assert s[x].mnemonic == "mov" and s[x].op_str == f"{dst}, qword ptr [{base} + {off:#x}]"
    assert s[site+5].mnemonic == "cmp" and s[site+5].op_str.endswith(", 0x1a2")
    assert s[site+15].mnemonic == "jne" and int(s[site+15].op_str, 16)-submit in s
    print(f"{reg+0x108:#x} -> {submit:#x}  {submit+site:#x} -> {guard:#x} vector={ptr:#x}/{ptr+8:#x}")

# Object symbol fragment, target address (GOT slot for type 9), relocation type.
bindings = {
    0x5e: ("drop_in_place", 0x44e0810, 4), 0xad: ("lookup", 0x4716be0, 4),
    0xb3: ("DEFAULT", 0x64fdaf8, 2), 0xc5: ("DEFAULT", 0x64fda80, 2),
    0xd9: ("shortfall", 0x64e7a70, 9), 0x1e0: ("DEFAULT", 0x64fda80, 2),
    0x1f6: ("DEFAULT", 0x64fdaf8, 2), 0x1fd: (".data.rel.ro", 0x648c498, 2),
    0x204: (".data.rel.ro", 0x648c4c0, 2), 0x218: ("Once4call", 0x64df9f0, 9),
    0x22f: (".rodata", 0x7d3212, 2), 0x236: (".data.rel.ro", 0x648c5f8, 2),
    0x23d: (".data.rel.ro", 0x648b990, 2), 0x24d: ("unwrap_failed", 0x64df6a0, 9),
    0x25c: ("drop_in_place", 0x44e0810, 4), 0x264: ("_Unwind_Resume", 0x63f0a50, 4),
    0x26a: ("panic_in_cleanup", 0x64df4c0, 9)}
for off, addr in [(0xf4, 0x451210), (0xfc, 0x450170), (0x110, 0x4599a0),
                  (0x160, 0x451210), (0x168, 0x450170), (0x17c, 0x4599a0), (0x18c, 0x4599a0)]:
    bindings[off] = ("LCPI", addr, 2)
for slot, dest in {0x64e7a70: 0x3bebd70, 0x64df9f0: 0x5c87d50, 0x64df6a0: 0x1680c30,
                   0x64df4c0: 0x1680cab, 0x64fda80: 0x44e9f40, 0x648c5f8: 0x44e0810,
                   0x648c610: 0x46ef6d0, 0x648c4b0: 0x44dd1b0, 0x648c4b8: 0x44db370}.items():
    assert relative[slot] == dest
assert read(0x64fdaf8, 4) == struct.pack("<I", 3)
assert read(0x648c4a0, 16) == struct.pack("<QQ", 8, 8)
assert read(0x648c600, 16) == struct.pack("<QQ", 112, 16)
assert read(0x4599a0, 8) == struct.pack("<d", 1e6)
for loc, suffix, line, col in [(0x648b990, b"l1/src/dex_registry/clearinghouses.rs", 11, 29),
                               (0x648c4c0, b"/library/std/src/sync/once.rs", 219, 20)]:
    length, row, column = struct.unpack("<QII", read(loc+8, 16))
    assert read(relative[loc], length).endswith(suffix) and (row, column) == (line, col)
assert read(0x63f0a50, 6) == bytes.fromhex("ff2522d70f00")
plt = elf.get_section_by_name(".rela.plt")
assert any(r["r_offset"] == 0x64ee178 and r["r_info_type"] == 7 and
           elf.get_section(plt["sh_link"]).get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"
           for r in plt.iter_relocations())


def rebuild(out):
    flags = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3",
             "-Ccodegen-units=1", "-Coverflow-checks=yes"]
    print(subprocess.check_output(flags[:2]+["-V"], text=True).strip(), *flags[2:])
    lib = out/"libdeps.rlib"
    subprocess.run(flags+["--crate-type=lib", P/"deps.rs", "-o", lib], check=True)
    src = [P/"check.rs", "--extern", f"deps={lib}"]
    subprocess.run(flags+src+["--test", "-o", out/"tests"], check=True)
    log = subprocess.check_output([out/"tests", "--test-threads=1"], text=True)
    print("\n".join(x for x in log.splitlines() if x.startswith("test tests")))
    subprocess.run(flags+src+["--crate-type=lib", "--emit=obj", "-o", out/"check.o"], check=True)
    obj = ELFFile(io.BytesIO((out/"check.o").read_bytes()))
    sec, = [s for s in obj.iter_sections() if s.name.startswith(".text._ZN5check5check17h")]
    rel = obj.get_section_by_name(".rela"+sec.name)
    syms = obj.get_section(rel["sh_link"])
    assert rel.num_relocations() == len(bindings) == 24
    seen = set()
    for r in rel.iter_relocations():
        off = r["r_offset"]
        tag, addr, kind = bindings[off]
        sym = syms.get_symbol(r["r_info_sym"])
        assert r["r_info_type"] == kind and off not in seen
        seen.add(off)
        assert r["r_addend"] == (116 if off in (0xb3, 0x1f6) else -4)
        section = obj.get_section(sym["st_shndx"]) if isinstance(sym["st_shndx"], int) else None
        assert tag in (sym.name or section.name), (off, sym.name, tag)
        if tag in ("LCPI", ".rodata"):
            size = 43 if tag == ".rodata" else 8 if addr == 0x4599a0 else 16
            pos = sym["st_value"]
            assert section.data()[pos:pos+size] == read(addr, size)
    return sec.data()


def compare(a, data, obj):
    assert len(data) == len(obj) == 622
    diff = [k for k, (x, y) in enumerate(zip(data, obj)) if x != y]
    mask = {k for off in bindings for k in range(off, off+4)}
    assert len(mask) == 96 and not set(diff)-mask, "unmasked byte"
    ins = {i.address-a: i for i in md.disasm(data, a)}
    branches = [i for i in ins.values() if i.group(capstone.CS_GRP_JUMP)]
    assert len(branches) == 17 and all(i.operands[0].imm-a in ins for i in branches)
    assert sum(i.size for i in ins.values()) == 622
    ends = {x+i.size: i for x, i in ins.items()}
    for off, (_, dest, kind) in bindings.items():
        i = ends[off+4]
        if kind == 4:
            assert i.mnemonic == "call" and i.imm_size == 4
            actual = i.operands[0].imm
        else:
            assert i.disp_offset == i.size-4 and any(op.type == capstone.x86.X86_OP_MEM and
                op.mem.base == capstone.x86.X86_REG_RIP for op in i.operands), (hex(off), i.mnemonic, i.op_str, i.disp_size)
            assert (kind == 9) == (i.mnemonic == "call")
            assert struct.unpack_from("<i", data, off)[0] == i.disp
            actual = i.address+i.size+i.disp
        assert actual == dest, "wrong destination"
    return diff


with tempfile.TemporaryDirectory(dir="work") as tmp:
    obj = rebuild(Path(tmp))
print("check section sha256", sha(obj))
for a in [A, Z]:
    data = read(a, 622)
    diff = compare(a, data, obj)
    print(f"{a:#x}..{a+622:#x} sha256={sha(data)} raw={622-len(diff)}/622 nonrel=526/526 fields=24 jumps=17")
    print("raw differing offsets (hex)", " ".join(f"{k:x}" for k in diff))
    for pos, reason in [(0xe0, "unmasked byte"), (0xd9, "wrong destination")]:
        bad = bytearray(data)
        if pos == 0xe0:
            bad[pos] ^= 1  # jbe -> ja
        else:
            struct.pack_into("<i", bad, pos, 0x64df9f0-(a+pos+4))  # Once instead of shortfall
        try:
            compare(a, bytes(bad), obj)
        except AssertionError as exc:
            assert str(exc) == reason
            print(f"rejected +{pos:#x}: {exc}")
        else:
            raise AssertionError("accepted corruption")
