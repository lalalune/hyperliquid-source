"""Static Linux AMD64 RE-008 checks. Run from repository root."""
import hashlib
import io
import re
import struct
import subprocess
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(node).hexdigest() == digest
elf = ELFFile(io.BytesIO(node))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
print("RE-008 #3926 node115", digest, "capstone", cs.__version__, "elftools", elftools.__version__)


def read(va, size):
    off, = elf.address_offsets(va, size)
    return node[off:off+size]


def relative(va):
    return va + struct.unpack("<i", read(va, 4))[0]


def extent(fde):
    # PC-relative sdata4 as specified by this CIE's R encoding.
    assert read(fde + 4, 4) == struct.pack("<I", fde + 4 - 0x103d604)
    start = relative(fde + 8)
    return start, start + int.from_bytes(read(fde + 12, 4), "little")


assert read(0x103d60c, 17).hex() == "017a504c5200017810079b11244b051b1b"
start, end = extent(0x138bb24)
assert (start, end) == (0x5942cc0, 0x5942db9)
assert read(0x138bb34, 1) == b"\x04"
lsda = relative(0x138bb35)
assert lsda == 0x3d8dd0
print(f"FDE 138bb24 [{start:x},{end:x}) LSDA {lsda:x}")
for fde, site in [(0x1367638, 0x564c1a0), (0x136768c, 0x564c520)]:
    a, b = extent(fde)
    ins = {i.address: i for i in md.disasm(read(a, b-a), a)}
    call = ins[site]
    assert call.mnemonic == "call" and call.operands[0].imm == start
    print(f"xref [{a:x},{b:x}) {site:x} {call.mnemonic} {call.op_str}")

slots = {0x64df480: 0x6355830, 0x64e64b8: 0x57e8bd0,
         0x64df4a0: 0x635de30, 0x64df490: 0x141e251}
rela = elf.get_section_by_name(".rela.dyn")
assert {s: v for s, t, v in struct.iter_unpack("<QQq", rela.data()) if t == 8 and s in slots} == slots
for s, v in slots.items():
    print(f"RELATIVE {s:x} -> {v:x}")
plt = elf.get_section_by_name(".rela.plt")
sym = elf.get_section(plt["sh_link"])
assert any(r["r_offset"] == 0x64ee178 and sym.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"
           for r in plt.iter_relocations())
assert read(0x63f0a50, 2) == b"\xff\x25" and relative(0x63f0a52) + 4 == 0x64ee178


def check(body, table):
    assert table[:4] == bytes.fromhex("ffff010b")
    # Two ULEB128 call-site records with omitted LPStart and type table.
    stream = io.BytesIO(table[4:])
    def uleb():
        n = 0
        for shift in range(0, 64, 7):
            byte = stream.read(1)[0]
            n |= (byte & 127) << shift
            if byte < 128:
                return n
        raise ValueError("overlong ULEB")
    off, size, pad, action = [uleb() for _ in range(4)]
    assert (start+off, size, start+pad, action) == (0x5942d45, 17, 0x5942d9e, 0), "cleanup landing"
    assert [uleb() for _ in range(4)] == [off+size, end-start-off-size, 0, 0]
    assert stream.tell() == table[3]
    code = {i.address: i for i in md.disasm(body, start)}
    assert sum(i.size for i in code.values()) == end-start
    assert [i.address for i in code.values() if i.mnemonic == "call"] == [
        0x5942cfb, 0x5942d50, 0x5942d76, 0x5942d98, 0x5942dab, 0x5942db4]
    for site, slot in [(0x5942cfb, 0x64df480), (0x5942d50, 0x64e64b8),
                       (0x5942d76, 0x64df4a0), (0x5942d98, 0x64df490),
                       (0x5942dab, 0x64df4a0)]:
        i = code[site]
        assert i.address+i.size+i.operands[0].mem.disp == slot, "call slot"
    assert code[0x5942db4].operands[0].imm == 0x63f0a50
    assert code[0x5942d04].mnemonic == "je" and code[0x5942d04].operands[0].imm == 0x5942d8e
    assert code[0x5942d8d].mnemonic == "ret"
    assert code[0x5942d56].op_str == "al, al" and code[0x5942d62].mnemonic == "cmovne"
    assert code[0x5942d6a].op_str == "byte ptr [rbx], cl"
    assert [code[x].operands[1].imm for x in [0x5942cf6, 0x5942d6c, 0x5942d8e,
                                             0x5942d93, 0x5942da1]] == [56, 56, 8, 56, 56]
    return code, start + pad


body, table = read(start, end-start), read(lsda, 15)
code, landing = check(body, table)
print("LSDA", table.hex(), "cleanup [5942d45,5942d56) -> 5942d9e")
for i in code.values():
    print(f"{i.address:x} {i.mnemonic} {i.op_str}".rstrip())
for buf, offset, reason in [(table, 7, "cleanup landing"), (body, 0x5942dad-start, "call slot")]:
    corrupt = bytearray(buf)
    corrupt[offset] ^= 1
    try:
        check(body, corrupt) if buf is table else check(corrupt, table)
    except AssertionError as exc:
        assert str(exc) == reason
        print(f"rejected {reason} XOR 1 at {(lsda if buf is table else start)+offset:x}")
    else:
        raise AssertionError("mutation accepted")

def path(case):
    # Traverse the selected basic blocks, counting observed call slots.
    pc, calls, releases, tag = start, 0, 0, 128
    for _ in range(len(code)):
        i = code[pc]
        pc += i.size
        if i.mnemonic == "je":
            if case == "null":
                pc = i.operands[0].imm
        elif i.mnemonic == "call":
            if i.operands[0].type == cs.CS_OP_IMM:
                assert i.operands[0].imm == 0x63f0a50 and case == "unwind"
                break
            target = slots[pc + i.operands[0].mem.disp]
            if target == 0x141e251:
                assert case == "null"
                break
            if target == 0x57e8bd0:
                calls += 1
                if case == "unwind":
                    pc = landing
            if target == 0x635de30:
                releases += 1
        elif i.address == 0x5942d6a:
            al = {"zero": 0, "one": 1, "high": 128}[case]
            tag = code[0x5942d58 if al else 0x5942d5d].operands[1].imm
        elif i.mnemonic == "ret":
            assert case in ("zero", "one", "high")
            break
    else:
        raise AssertionError("no terminal")
    return case, calls, releases, tag


expected = [path(k) for k in ("null", "unwind", "zero", "one", "high")]
print("static paths (case, verify, release, slot[0])", expected)
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for profile in ([], ["--release"]):
    cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2", "--manifest-path",
           "src/node115-certificate-caller/Cargo.toml", *profile, "--test", "timeout_payload",
           "--", "--nocapture"]
    print(" ".join(cmd))
    out = subprocess.check_output(cmd, text=True)
    print(out.strip())
    seen = re.findall(r"row (\w+) calls=(\d+) releases=(\d+) tag=(\d+)", out)
    assert [(k, int(a), int(b), int(c)) for k, a, b, c in seen] == expected
