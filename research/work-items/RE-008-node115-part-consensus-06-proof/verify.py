"""Offline static comparison. Run from the repository root with assertions on."""
import hashlib
import io
from pathlib import Path
import random
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
src = Path("src/node115-indirect-triplet-insert")
work = Path("work/c06")
work.mkdir(exist_ok=True, parents=True)
data = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-008 #3926 node115", digest, "capstone", cs.__version__)
elf = ELFFile(io.BytesIO(data))
text = elf.get_section_by_name(".text")
eh = elf.get_section_by_name(".eh_frame")
assert eh["sh_addr"] == eh["sh_offset"]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {}


def frame(offset, cie, start, stop):
    assert eh["sh_addr"] <= offset < eh["sh_addr"] + eh["sh_size"]
    size, back, relative, length = struct.unpack_from("<IIiI", data, offset)
    assert offset + 4 - back == cie and size >= 16
    assert data[cie+4:cie+8] == bytes(4)
    # zR or zPLR, final R encoding pcrel/sdata4.
    assert data[cie+8:cie+11] == b"\x01zR" and data[cie+16] == 27 or (
        data[cie+8:cie+13] == b"\x01zPLR" and data[cie+24] == 27)
    assert offset + 8 + relative == start and start + length == stop
    pos = start - text["sh_addr"] + text["sh_offset"]
    raw = data[pos:pos+length]
    decoded = list(md.disasm(raw, start))
    assert decoded[-1].address + decoded[-1].size == stop
    ins.update((i.address, i) for i in decoded)
    for i in decoded:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            dest = i.operands[0].imm
            if start <= dest < stop:
                assert dest in ins
    print(f"FDE {offset:x} CIE {cie:x} [{start:x},{stop:x})", len(decoded),
          "instructions", hashlib.sha256(raw).hexdigest())


frame(0x11b2110, 0x103d604, 0x2e098e0, 0x2e11140)
frame(0x10fa178, 0x103d604, 0x2346b80, 0x2346e98)
frame(0xd44330, 0xca6ed8, 0x26d4280, 0x26d4376)
frame(0x1312674, 0x103d604, 0x4f440e0, 0x4f441f4)
ranges = [(0x2e0f4d3, 0x2e0f4f4), (0x2e0f518, 0x2e0f624),
          (0x2e1066e, 0x2e1068c), (0x2e107e4, 0x2e107f4),
          (0x2346b8e, 0x2346bf5), (0x2346ca0, 0x2346cbd),
          (0x2346ced, 0x2346d65), (0x2346d87, 0x2346d92),
          (0x2346e16, 0x2346e64), (0x26d42c8, 0x26d42f6),
          (0x26d434b, 0x26d4369)]
for start, end in ranges:
    while start < end:
        i = ins[start]
        print(f"{start:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
        start += i.size
    assert start == end


def edge(pc, mnemonic, dest):
    i = ins[pc]
    assert i.mnemonic == mnemonic and i.operands[0].imm == dest


edge(0x2e0f4f2, "jne", 0x2e0f518)
edge(0x2e0f51b, "je", 0x2e0f548)
edge(0x2e0f540, "ja", 0x2e0f54e)
edge(0x2e0f5f8, "call", 0x2346b80)
edge(0x2e0f61e, "jae", 0x2e1066e)
edge(0x2e10672, "jae", 0x2e107e4)
edge(0x2e10682, "call", 0x26d4280)
for pc in (0x2e10687, 0x2e107ef):
    edge(pc, "jmp", 0x2e0f624)
incoming = [i.address for i in ins.values() if i.group(cs.CS_GRP_JUMP)
            and i.operands[0].type == cs.CS_OP_IMM
            and 0x2e1066e <= i.operands[0].imm < 0x2e1068c]
assert incoming == [0x2e0f61e]
call = ins[0x2e107e9]
slot = call.address + call.size + call.disp
assert call.mnemonic == "call" and slot == 0x64e8778
rela = elf.get_section_by_name(".rela.dyn")
assert [(r["r_info_type"], r["r_addend"]) for r in rela.iter_relocations()
        if r["r_offset"] == slot] == [(8, 0x4f440e0)]
print("alternate call slot 64e8778 RELATIVE 4f440e0")
assert [ins[a].mnemonic for a in (0x26d42d6, 0x26d42e4, 0x26d42f2,
                                  0x26d434f, 0x26d435b, 0x26d4367)] == [
    "setl", "setb", "jae", "setl", "setb", "jb"]


def parameters(code):
    strides = {code[a].operands[2].imm for a in (0x2e0f559, 0x2e0f560, 0x2e0f567)}
    assert strides == {code[0x2346bc8].disp} == {code[0x2346d53].disp}
    assert code[0x2346bcf].disp == code[0x2346d5c].disp
    assert code[0x2e1067d].operands[1].imm == 1
    return (strides.pop(), code[0x2346bcf].disp,
            code[0x2e0f61a].operands[1].imm, code[0x2e1066e].operands[1].imm)


def expected(case, params):
    stride, key, lower, upper = params
    cap, head, n, storage = case
    if n >= upper:
        return "Large" + " 18446744073709551615:18446744073709551615" * n
    # Lift the unsigned subtract/JA split and producer's span exchange.
    h = head - (cap if head >= cap else 0)
    tail = cap - h
    end, extra = (cap, n - tail) if n > tail else (h + n, 0)
    origins = list(range(h * stride, end * stride, stride))
    origins.extend(range(0, extra * stride, stride))
    rows = list(enumerate(origins))
    route = "Bypass"
    if n >= lower:
        route = "Inserted"
        rows.sort(key=lambda pair: struct.unpack_from("<iII", storage, pair[1] + key))
    return route + "".join(f" {p}:{j}" for j, p in rows)


rng = random.Random(3926)
cases = [(0, 0, 0, b"")]
pool = [(0, 0, 0), (0x80000000, 0, 0), (0, 0xffffffff, 0),
        (0, 0, 0xffffffff), (0x7fffffff, 0, 0), (0, 0, 1)]
for cap in (*range(1, 23), 31):
    buf = bytearray(rng.randbytes(cap * 120))
    for j in range(cap):
        struct.pack_into("<III", buf, j * 120 + 32, *pool[j % len(pool)])
    for head in range(cap * 2):
        for n in range(min(cap, 22) + 1):
            cases.append((cap, head, n, buf))
inputs = "".join(f"{h} {n} " + " ".join(buf[i:i+120].hex()
                 for i in range(0, len(buf), 120)) + "\n" for _, h, n, buf in cases)
rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
print(subprocess.check_output(rust[:2] + ["-V"], text=True).strip())
lib = work / "libtriplet.rlib"
subprocess.run(rust + ["--crate-type=lib", "--crate-name=node115_indirect_triplet_insert",
                       src / "lib.rs", "-o", lib], check=True)
subprocess.run(rust + [packet / "probe.rs", "--extern",
                       f"node115_indirect_triplet_insert={lib}", "-o", work / "probe"], check=True)
actual = subprocess.check_output([work / "probe"], input=inputs, text=True).splitlines()
params = parameters(ins)
assert len(actual) == len(cases)
for case, line in zip(cases, actual):
    assert line == expected(case, params), (case[:3], line, expected(case, params))
print("stride/key/lower/upper", params, "matches", len(cases))
for route in ("Bypass", "Inserted", "Large"):
    print(route, sum(line.startswith(route) for line in actual))
for addresses, value in [([0x2e1066e], 20), ([0x2346bcf, 0x2346d5c], 28)]:
    changed = ins.copy()
    for addr in addresses:
        raw = bytearray(ins[addr].bytes)
        raw[-1] = value
        changed[addr] = next(md.disasm(raw, addr))
    mutant = parameters(changed)
    failures = [c[:3] for c, line in zip(cases, actual) if expected(c, mutant) != line]
    assert failures
    print("rejected mutated decode", mutant, "mismatches", len(failures), "first", failures[0])
