"""MIT. Run from checkout root with python3 (assertions enabled)."""
import hashlib
import io
import os
from pathlib import Path
import re
import struct
import subprocess
from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("enable assertions")
here = Path(__file__).resolve().parent
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
raw = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(raw).hexdigest() == sha
elf = ELFFile(io.BytesIO(raw))
print("node115", sha)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())


def read(addr, n):
    off, = elf.address_offsets(addr, n)
    return raw[off:off+n]


def u(b, i=0):
    return struct.unpack_from("<I", b, i)[0]


def pc(a):
    return a + struct.unpack("<i", read(a, 4))[0]


def word(x):
    return struct.pack("<i", x)


hdr = elf.get_section_by_name(".eh_frame_hdr")
h, base = hdr.data(), hdr["sh_addr"]
assert h[:4] == bytes.fromhex("011b033b")
index = {base+x: base+y for x, y in struct.iter_unpack("<ii", h[12:])}
assert len(index) == u(h, 8)


def frame(a):
    f = index[a]
    assert pc(f+8) == a
    return f, u(read(f+12, 4))


md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def decode(a):
    _, n = frame(a)
    ins = {i.address: i for i in md.disasm(read(a, n), a)}
    assert sum(i.size for i in ins.values()) == n
    for i in ins.values():
        if i.group(CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            assert i.operands[0].imm in ins
    return ins


def cargo(action, manifest, out, flags=""):
    cmd = ["cargo", "+1.95.0", action, "--release", "--offline", "--locked",
           "-j2", "--manifest-path", str(manifest), "--target-dir", str(out)]
    run = subprocess.run(cmd, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         env={**os.environ, "RUSTFLAGS": flags, "CARGO_BUILD_JOBS": "2"})
    if run.returncode:
        raise RuntimeError(run.stdout[-1500:])
    return run.stdout


tests = cargo("test", "src/node115-risk-available-margin/Cargo.toml", "work/r52test")
assert "deficits_propagate_isolated_bounds_failure_before_and_after_first_push ... ok" in tests
print("probe tests passed", re.findall(r"test result: ok. (\d+) passed", tests))


def build(packet, out):
    manifest = here.parent / packet / "harness/Cargo.toml"
    cargo("build", manifest, out, "-C save-temps")
    found = []
    for obj in Path(out, "release/deps").glob("folds-*margin*.rcgu.o.rcgu.o"):
        e = ELFFile(io.BytesIO(obj.read_bytes()))
        syms = e.get_section_by_name(".symtab")
        for s in syms.iter_symbols():
            if s["st_info"]["type"] == "STT_FUNC" and "GT$8deficits17h" in s.name:
                sec = e.get_section(s["st_shndx"])
                assert s["st_value"] == 0 and s["st_size"] == sec.data_size
                ls = e.get_section_by_name(".gcc_except_table."+s.name)
                found.append((e, sec, ls))
    only, = found
    return only


_, alt, alt_ls = build("RE-007-i3916-risk-rebuild-available-operands", "work/r52")
e, sec, ls = build("RE-007-node115-margin-folds", "work/r52jem")
code, table = sec.data(), ls.data()
assert alt.data_size == 868 and alt_ls.data() != table
print("other harness", alt.data_size, "LSDA", alt_ls.data().hex())
print("deficits text", code.hex())
print("LSDA", table.hex())


def rels(name):
    syms = e.get_section_by_name(".symtab")
    for r in e.get_section_by_name(".rela"+name).iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        label = sym.name or e.get_section(sym["st_shndx"]).name
        yield r["r_offset"], r["r_info_type"], r["r_addend"], label


# Determine placements from outside the measured text, FDE and exception table.
call = decode(0x3914420)[0x3914520]
assert call.mnemonic == "call"
a = call.operands[0].imm
assert a == 0x3beb390
print("caller", hex(call.address), call.bytes.hex(), hex(a))
eh = e.get_section_by_name(".eh_frame").data()
rr = list(rels(".eh_frame"))
off, = [o-8 for o, _, _, name in rr if name == sec.name]
fde = eh[off:off+4+u(eh, off)]
assert u(fde, 12) == len(code) == 880 and fde[16] == 4
assert [(o-off, k, add, name) for o, k, add, name in rr if off <= o < off+len(fde)] == [
    (8, 2, 0, sec.name), (17, 2, 0, ls.name)]
assert e.get_section_by_name(".rela"+ls.name) is None
next_f, _ = frame(0x3bec100)
prev, _ = frame(0x3beac00)
f = prev + 4 + u(read(prev, 4))
assert f + len(fde) == next_f
cie = next_f + 4 - u(read(next_f+4, 4))
assert prev + 4 - u(read(prev+4, 4)) == cie
assert read(next_f+16, 1) == b"\x04"
local_cie = off+4-u(fde, 4)
assert eh[local_cie:local_cie+19] == read(cie, 19)
assert eh[local_cie+23:local_cie+32] == read(cie+23, 9)
assert (local_cie+19, 2, 0, "DW.ref.rust_eh_personality") in rr
l = pc(next_f+17)-len(table)
assert l % ls["sh_addralign"] == 0
print("peer placements FDE/CIE/text/LSDA", *map(hex, [f, cie, a, l]))
print("compiler FDE", fde.hex(), "CIE backref +4 PC32 +8 text +17 LSDA")
placed = fde[:4]+word(f+4-cie)+word(a-f-8)+fde[12:17]+word(l-f-17)+fde[21:]
assert frame(a) == (f, len(code))
assert placed == read(f, len(fde)) and table == read(l, len(table))
print("linked FDE", placed.hex(), "raw differences before/after",
      sum(x != y for x, y in zip(fde, placed)), 0)
print("exact FDE and LSDA bytes", len(fde), len(table))

ins = decode(a)
target = read(a, len(code))
mask = set()
symbols = {}
for o, k, add, name in rels(sec.name):
    assert k in (2, 4, 9) and add == -4
    mask.update(range(o, o+4))
    symbols[a+o] = name
    print("text RELA", o, k, add, name)
diff = {i for i, pair in enumerate(zip(code, target)) if pair[0] != pair[1]}
assert len(mask) == 52 and diff <= mask
print("text raw differences", len(diff), "outside RELA", len(diff-mask))


def rows(b):
    assert b[:3] == b"\xff\xff\x01"
    p = 3

    def leb():
        nonlocal p
        v = shift = 0
        while True:
            x = b[p]
            p += 1
            v |= (x & 127) << shift
            if x < 128:
                return v
            shift += 7

    size = leb()
    stop = p + size
    out = []
    while p < stop:
        start, length, pad, action = (leb() for _ in range(4))
        assert not action and a+start in ins and (not pad or a+pad in ins)
        assert a+start+length in ins or start+length == len(code)
        out.append((start, start+length, pad))
    assert p == stop and not any(b[p:])
    return out


ranges = rows(table)
print("LSDA offsets [start,end),pad", ranges)
dynamic = {o: add for o, info, add in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
           if info == 8 and o in {0x64e6d20, 0x64e4ea8, 0x64e95d0, 0x64e8bb0, 0x64df6a0, 0x64df4a0, 0x64df620}}
calls = [i for i in ins.values() if i.mnemonic == "call"]
expected = [0x3beb980, 0x4524e40, 0x43bc3d0, 0x37c5ba0, a+880, 0x43bc3d0,
            0x1680c30, 0x635de30, 0x63f0a50]
roles = ["totals", "event", "grow_one", "Iter", "available", "grow_one",
         "unwrap_failed", "_rjem_sdallocx", "_Unwind_Resume"]
assert len(calls) == len(expected)
for i, dest, role in zip(calls, expected, roles):
    op = i.operands[0]
    if op.type == X86_OP_IMM:
        got = op.imm
    else:
        assert op.mem.base == X86_REG_RIP
        got = dynamic[i.address+i.size+op.mem.disp]
    assert got == dest and role in symbols[i.address+i.size-4]
    if role != "_Unwind_Resume":
        frame(dest)
    print(hex(i.address), i.bytes.hex(), role, hex(dest))


stub = next(md.disasm(read(expected[-1], 6), expected[-1]))
assert stub.mnemonic == "jmp" and stub.operands[0].mem.base == X86_REG_RIP
slot = stub.address + stub.size + stub.operands[0].mem.disp
plt = elf.get_section_by_name(".rela.plt")
jump, = [r for r in plt.iter_relocations() if r["r_offset"] == slot]
assert jump["r_info_type"] == 7
assert elf.get_section(plt["sh_link"]).get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume"
print("Resume PLT", stub.bytes.hex(), "JUMP_SLOT", hex(slot))


def check_paths(b):
    pads = []
    for i in calls:
        ip = i.address + i.size - 1 - a
        pad, = [p for x, y, p in rows(b) if x <= ip < y]
        pads.append(pad)
    assert pads == [836]*3 + [838]*3 + [836, 0, 0]


check_paths(table)
tail = [i for x, i in ins.items() if x >= a+836]
assert [i.mnemonic for i in tail] == [
    "jmp", "mov", "mov", "test", "je", "mov", "shl", "lea", "xor", "call", "mov", "call"]
assert tail[0].operands[0].imm == a+838 and tail[4].operands[0].imm == tail[-2].address
for i in tail:
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
# Both mutations still decode and land on real instruction boundaries.
for offset in [836, 872]:
    bad = bytearray(table)
    bad[13] = 128 | (offset & 127)
    assert rows(bad)[1][2] == offset
    try:
        check_paths(bad)
    except AssertionError:
        print("rejected LSDA middle pad 838 ->", offset)
    else:
        raise AssertionError("accepted changed cleanup edge")


def verify_pointer(record):
    addr = f+17+struct.unpack_from("<i", record, 17)[0]
    assert read(addr, len(table)) == table


verify_pointer(placed)
try:
    verify_pointer(placed[:17]+word(l+4-f-17)+placed[21:])
except AssertionError:
    print("rejected LSDA placement +4")
else:
    raise AssertionError("accepted displaced LSDA")

available = decode(expected[4])
branch = available[0x3beb8d6]
assert branch.mnemonic == "jae" and branch.operands[0].imm == 0x3beb962
panic = available[0x3beb96c]
assert panic.mnemonic == "call" and panic.operands[0].mem.base == X86_REG_RIP
assert dynamic[panic.address+panic.size+panic.operands[0].mem.disp] == 0x1680cbf
frame(0x1680cbf)
for x in [0x3beb8d3, branch.address, 0x3beb962, 0x3beb969, panic.address]:
    i = available[x]
    print(hex(x), i.bytes.hex(), i.mnemonic, i.op_str)
