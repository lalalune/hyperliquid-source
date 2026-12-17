"""Run from the repository root. Compile objects only, never link the probe."""
import hashlib
import re
import struct
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
start = 0x477c6b0
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def decode(data, base):
    ins = {i.address: i for i in md.disasm(data, base)}
    assert sum(i.size for i in ins.values()) == len(data)
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def read(va, n):
    pos, = elf.address_offsets(va, n)
    stream.seek(pos)
    return stream.read(n)


def body(fde, cie, lo, hi):
    # These two CIEs specify signed 4-byte PC-relative initial locations.
    assert read(cie, 25).startswith({
        0xca6ed8: bytes.fromhex("1400000000000000017a5200017810011b"),
        0x103d604: bytes.fromhex("1c00000000000000017a504c5200017810079b11244b051b1b")
    }[cie])
    size, back, rel, span = struct.unpack("<IIiI", read(fde, 16))
    assert size >= 12 and fde + 4 - back == cie
    assert fde + 8 + rel == lo and lo + span == hi
    print(f"FDE {fde:#x} CIE {cie:#x} [{lo:#x},{hi:#x}) {span}")
    return read(lo, span)


def cfg(data, base):
    ins = decode(data, base)
    pending = [base]
    seen = set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret"):
            pending.append(pc + i.size)
    assert all(i.mnemonic == "nop" for pc, i in ins.items() if pc not in seen)
    assert [i.address for i in ins.values() if i.mnemonic == "ret"] == [base+len(data)-1]
    print("CFG instructions", len(ins), "reachable", len(seen))
    return ins


def compile_body(folder, name, source):
    path = folder / (name + ".rs")
    path.write_text(source)
    obj = path.with_suffix(".o")
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-O", "--crate-type=lib",
                    "--emit=obj", str(path), "-o", str(obj)], check=True)
    with obj.open("rb") as f:
        e = ELFFile(f)
        sec = ".text.collapse_report_runs"
        data = e.get_section_by_name(sec).data()
        table = e.get_section_by_name(".rela" + sec)
        symbols = e.get_section(table["sh_link"])
        refs = {}
        for r in table.iter_relocations():
            assert r["r_info_type"] == 9 and r["r_addend"] == -4
            refs[r["r_offset"]] = symbols.get_symbol(r["r_info_sym"]).name
    print(name, len(data), refs, data.hex())
    return data, refs


def compare(data, candidate):
    # No change to any instruction. Check the four variable fields separately.
    assert len(data) == 450 and len(candidate) == 473
    a, b = decode(data, start), decode(candidate, 0)
    assert data[-15:] == candidate[-15:]
    for off in (0x1f, 0x66):
        for code, base, total in ((a, start, len(data)), (b, 0, len(candidate))):
            assert code[base+off].operands[0].imm == base+total-15
    for off, slot in ((0x87, 0x64df9f8), (0xd7, 0x64df4a0)):
        call = a[start+off]
        assert call.address + call.size + call.disp == slot
        assert b[off].disp == 0
    for lo, hi in ((0, 0x21), (0x25, 0x68), (0x6c, 0x89), (0x8d, 0xd9)):
        assert data[lo:hi] == candidate[lo:hi]


print(sys.version.split()[0], cs.__version__, elftools.__version__)
print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip())
with target.open("rb") as stream:
    assert hashlib.file_digest(stream, "sha256").hexdigest() == digest
    print("node115", digest)
    stream.seek(0)
    elf = ELFFile(stream)
    caller = decode(body(0x12c6d04, 0x103d604, 0x476be20, 0x476bf6c), 0x476be20)
    edge = caller[0x476be7d]
    assert edge.mnemonic == "call" and edge.operands[0].imm == start
    for pc, i in caller.items():
        if 0x476be78 <= pc <= 0x476be95:
            show(i)
    raw = body(0xf00ac0, 0xca6ed8, start, start+450)
    print("target", raw.hex())
    ins = cfg(raw, start)
    for pc, i in ins.items():
        if pc < start+0xdd or i.mnemonic == "call" or pc >= start+435:
            show(i)
    rel = elf.get_section_by_name(".rela.dyn")
    syms = elf.get_section(rel["sh_link"])
    slots = {}
    for r in rel.iter_relocations():
        if r["r_offset"] in (0x64df9f8, 0x64df4a0):
            slots[r["r_offset"]] = (r["r_info_type"], syms.get_symbol(r["r_info_sym"]).name,
                                    r["r_addend"])
    print("GOT", slots)
    assert slots == {0x64df9f8: (6, "bcmp", 0), 0x64df4a0: (8, "", 0x635de30)}
    for i in md.disasm(read(0x635de30, 25), 0x635de30):
        show(i)

src = Path("src/net-utils/src/rw_lock.rs").read_text()
def unit(header):
    return re.search("^" + header + r".*?^}", src, re.M | re.S)[0] + "\n"


probe = unit("pub struct WriterDelay ") + "#[unsafe(no_mangle)]\n" + unit("fn collapse_report_runs")
with TemporaryDirectory(dir="work") as tmp:
    plain, plain_refs = compile_body(Path(tmp), "plain", probe)
    rebuilt, refs = compile_body(Path(tmp), "sized", probe + (packet/"allocator.rs").read_text())
assert len(plain) == 476
assert plain_refs[0x89] == "bcmp" and plain_refs[0xdc].endswith("__rust_dealloc")
assert plain[0xd2:0xd7] == bytes.fromhex("ba01000000")
assert refs == {0x89: "bcmp", 0xd9: "sdallocx", 0x15a: "bcmp", 0x1b4: "sdallocx"}
assert plain[0x6c:0xcd] == rebuilt[0x6c:0xcd]
cfg(rebuilt, 0)
compare(raw, rebuilt)
print("prefix differing byte offsets", [hex(i) for i in range(221) if raw[i] != rebuilt[i]])
print("first collision [0x477c71c,0x477c78d) 113 bytes, 105 literal + 8 GOT")
print("prefix 221, epilogue 15, unmatched middle target 214 rebuilt 237")
for off in (0x21, 0x89, 0xbc, 0xd9):
    corrupt = bytearray(raw)
    corrupt[off] ^= 1
    try:
        compare(bytes(corrupt), rebuilt)
    except AssertionError:
        print(f"rejected target copy bit flip {start+off:#x}")
    else:
        raise AssertionError(off)
