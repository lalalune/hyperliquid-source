"""RE-011 #3917. Run from repository root. Read only the captured ELF."""
import hashlib
import json
import platform
import struct
import subprocess
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
prior = Path(__file__).resolve().parent.parent / "RE-011-node115-bridge-identity-batch-3"
record = json.loads((prior / "records.json").read_text())
node = Path("artifacts/node/115/hl-node")
digest = hashlib.file_digest(node.open("rb"), "sha256").hexdigest()
assert digest == record["target_sha256"] == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-011 #3917 node115", digest)
print(platform.python_version(), capstone.__version__, elftools.__version__,
      subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
target = ELFFile(node.open("rb"))
build = Path("work/n87build")
subprocess.run(["cargo", "+1.95.0", "rustc", "-j2", "--release", "--offline", "--locked",
                "--manifest-path", str(prior / "Cargo.toml"), "--target-dir", str(build),
                "--lib", "--", "-C", "save-temps"], check=True)
path, = (build / "release/deps").glob("agent_probe.agent_probe.*.rcgu.o")
obj = ELFFile(path.open("rb"))
name, = [s.name for s in obj.iter_sections()
         if s.name.startswith(".text.") and "AgentRequest11build_agent" in s.name]
table = name.replace(".text.", ".gcc_except_table.")
body = obj.get_section_by_name(name).data()
assert body == (prior / "body.bin").read_bytes()
lsda = obj.get_section_by_name(table).data()
frames = obj.get_section_by_name(".eh_frame").data()


def relocs(section):
    rel = obj.get_section_by_name(".rela" + section)
    syms = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        label = sym.name or obj.get_section(sym["st_shndx"]).name
        yield r["r_offset"], r["r_info_type"], label, r["r_addend"]


print("build_agent object", body.hex())
for offset, kind, sym, add in relocs(name):
    print(f"text+{offset:#x} type={kind} {sym} {add:+d}")
print("text differences before placement", sum(x != y for x, y in
      zip(body, (prior / "placed.bin").read_bytes())))


def read(va, size):
    off, = target.address_offsets(va, size)
    target.stream.seek(off)
    return target.stream.read(size)


def u32(data, pos):
    return struct.unpack_from("<I", data, pos)[0]


def field(value):
    return struct.pack("<i", value)


def header(data):
    assert data[:3] == b"\xff\xff\x01"
    length, start = leb(data, 3)
    return start, start + length


def leb(data, pos):
    n = 0
    for shift in range(0, 35, 7):
        x = data[pos]
        pos += 1
        n |= (x & 127) << shift
        if x < 128:
            return n, pos
    raise ValueError("long uleb")


# Only the preceding dispatcher supplies layout. Decode its zPLR pointers.
peer = 0x12aa5a4
prev = read(peer, 21)
cie = peer + 4 - u32(prev, 4)
fde = peer + 4 + u32(prev, 0)
pc = peer + 8 + u32(prev, 8)
assert pc == int(record["helper_entries"]["inner"], 16) and prev[16] == 4
start = pc + u32(prev, 12)
assert start == record["start"] and start + len(body) == record["end"]
prev_table = peer + 17 + struct.unpack_from("<i", prev, 17)[0]
_, extent = header(read(prev_table, 8))
base = (prev_table + extent + 3) & ~3
print(f"peer {pc:#x} FDE {peer:#x} LSDA {prev_table:#x} size {extent}")
print(f"derived text {start:#x} CIE {cie:#x} FDE {fde:#x} LSDA {base:#x}")
dyn = {a: b for a, t, b in struct.iter_unpack("<QQq", target.get_section_by_name(".rela.dyn").data())
       if t == 8}
personality, = [slot for slot, addr in dyn.items() if addr == 0x5cad7b0]
ref = "DW.ref.rust_eh_personality"
assert list(relocs(".data." + ref)) == [(0, 1, "rust_eh_personality", 0)]
rels = {label: off for off, kind, label, add in relocs(".eh_frame")
        if kind == 2 and add == 0 and label in (name, table, ref)}
f = rels[name] - 8
c = f + 4 - u32(frames, f + 4)
assert rels == {ref: c + 19, name: f + 8, table: f + 17}
raw_c = frames[c:f]
raw_f = frames[f:f + 4 + u32(frames, f)]
assert len(raw_c) == 32 and raw_c[8:14] == b"\x01zPLR\0"
assert all(frames[i:i+4] == bytes(4) for i in rels.values())
print("CIE", raw_c.hex(), "FDE", raw_f.hex(), "LSDA", lsda.hex())
print("PC32 +0", [(hex(i), k) for k, i in rels.items()])
print(f"DW.ref R_X86_64_64 +0 rust_eh_personality {personality:#x}->{dyn[personality]:#x}")
# Drop only trailing DW_CFA_nop padding and round to four bytes.
size = (len(raw_f.rstrip(b"\0")) + 3) & ~3
linked_c = raw_c[:19] + field(personality - cie - 19) + raw_c[23:]
linked_f = (field(size - 4) + field(fde + 4 - cie) + field(start - fde - 8)
            + raw_f[12:17] + field(base - fde - 17) + raw_f[21:size])


def compare(label, va, raw, placed):
    actual = read(va, len(placed))
    diffs = sum(a != b for a, b in zip(raw, actual)) + abs(len(actual) - len(raw))
    print(label, "raw", len(raw), "differences incl trim", diffs,
          "placed", len(placed), "diff", sum(a != b for a, b in zip(placed, actual)))
    assert placed == actual


compare("CIE", cie, raw_c, linked_c)
compare("FDE", fde, raw_f, linked_f)
compare("LSDA", base, lsda, lsda)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
code = read(start, len(body))
assert code == (prior / "placed.bin").read_bytes()
ins = {i.address: i for i in md.disasm(code, start)}
assert sum(i.size for i in ins.values()) == len(code)
calls = {start + off - (1 if kind == 4 else 2): label
         for off, kind, label, add in relocs(name) if kind in (4, 9) and add == -4}
calls = {a: label for a, label in calls.items() if a in ins and ins[a].mnemonic == "call"}
assert set(calls) == {a for a, i in ins.items() if i.mnemonic == "call"}


def slot(i):
    return i.address + i.size + i.disp


def routes(data):
    pos, end = header(data)
    result = {}
    cursor = 0
    while pos < end:
        lo, pos = leb(data, pos)
        count, pos = leb(data, pos)
        pad, pos = leb(data, pos)
        action, pos = leb(data, pos)
        assert action == 0 and lo == cursor and start + lo in ins
        cursor = lo + count
        if pad:
            assert start + pad in ins
        for a in calls:
            if lo <= a + ins[a].size - 1 - start < cursor:
                result[a] = start + pad if pad else 0
    assert pos == end and cursor == len(body) and result.keys() == calls.keys()
    return result


def check(data):
    mapping = routes(data)
    for a, label in calls.items():
        expected = {"intern": 0x45270cc, "update": 0x45270d9, "finalize": 0x45270d9}
        if mapping[a] != expected.get(label, 0):
            raise ValueError(label + " route")
    return mapping


mapping = check(read(base, len(lsda)))
for a, label in calls.items():
    if mapping[a] or label in ("memcpy", "_rjem_sdallocx"):
        i = ins[a]
        dest = dyn.get(slot(i))
        if label != "memcpy":
            assert dest == int(record["helper_entries"][label], 16)
        print(hex(a), label, i.bytes.hex(), hex(slot(i)),
              hex(dest) if dest else "dynamic", "pad", hex(mapping[a]))
    if label in ("update", "finalize"):
        n = 0
        for i in md.disasm(read(dest, { "update": 1066, "finalize": 765 }[label]), dest):
            if i.mnemonic == "call" and i.disp and dyn.get(slot(i)) == 0x5cda380:
                print("  permutation xref", hex(i.address), i.bytes.hex(), hex(slot(i)))
                n += 1
        assert n == 2

# Cross-check the external copy and resume imports from the dynamic tables.
def imported(section, address, kind):
    rel = target.get_section_by_name(section)
    sym, = [info >> 32 for off, info, _ in struct.iter_unpack("<QQq", rel.data())
            if off == address and info & 0xffffffff == kind]
    return target.get_section(rel["sh_link"]).get_symbol(sym).name


assert imported(".rela.dyn", slot(ins[0x4526ff4]), 6) == "memcpy"
plt = ins[0x45270f3].operands[0].imm
jump = next(md.disasm(read(plt, 6), plt))
assert jump.mnemonic == "jmp" and imported(".rela.plt", slot(jump), 7) == "_Unwind_Resume"
print("resume PLT", hex(plt), jump.bytes.hex(), hex(slot(jump)))
for a, op in [(0x4526e9e, "r14, qword ptr [rsp + 0x1c0]"),
              (0x4526fc1, "r14, qword ptr [rsp + 8]"),
              (0x45270cf, "rsi, qword ptr [rsp + 0x1b8]"),
              (0x45270dc, "rsi, qword ptr [rsp]")]:
    assert ins[a].mnemonic == "mov" and ins[a].op_str == op
assert ins[0x45270d7].op_str == "0x45270e0"
assert ins[0x45270e3].op_str == "0x45270f0"
assert calls[0x45270ea] == "_rjem_sdallocx" and calls[0x45270f3] == "_Unwind_Resume"
for a, i in ins.items():
    if 0x4526fc6 <= a <= 0x4527007:
        assert not set(i.regs_access()[1]) & {capstone.x86.X86_REG_R14, capstone.x86.X86_REG_R14D}
        assert not i.group(capstone.CS_GRP_JUMP)
    if a >= 0x45270cc:
        print(hex(a), i.bytes.hex(), i.mnemonic, i.op_str)

# Redirect one digest entry at a time to the valid but wrong string pad.
for index, label in enumerate(("update", "finalize")):
    bad = bytearray(lsda)
    pos = bad.index(b"\x99\x05", 4 if not index else lsda.index(b"\x99\x05") + 2)
    bad[pos] = 0x8c
    try:
        check(bad)
    except ValueError as exc:
        assert str(exc) == label + " route"
        print("rejected", label, "LSDA offset", pos, "99->8c")
    else:
        raise AssertionError("accepted wrong cleanup")
