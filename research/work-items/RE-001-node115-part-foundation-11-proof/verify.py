"""Static #115 pair-selection proof. Run from repository root."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("verification requires assertions")

packet = Path(__file__).resolve().parent
src = Path("src/node115-rng-buffer-selection")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
caller, reseed, refill = 0x1562120, 0x5bb9850, 0x5bba800
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
log = ["RE-001 #3906 node115 " + digest, "capstone " + cs.__version__]


def decode(code, start):
    ins = {i.address: i for i in md.disasm(code, start)}
    assert sum(i.size for i in ins.values()) == len(code)
    pos = start
    for a in sorted(ins):
        assert a == pos, "decode coverage gap"
        pos += ins[a].size
    for i in ins.values():
        if i.mnemonic.startswith("j"):
            assert i.operands[0].imm in ins
    return ins


def threshold(ins):
    cmp = ins[0x1562167]
    assert cmp.mnemonic == "cmp" and cmp.op_str == "rcx, 0x3f", "cursor threshold"
    assert ins[0x156216b].mnemonic == "jae" and ins[0x156216b].operands[0].imm == 0x1562190
    assert ins[0x1562190].mnemonic == "jne" and ins[0x1562190].operands[0].imm == 0x15621da


with open("artifacts/node/115/hl-node", "rb") as f:
    assert hashlib.file_digest(f, "sha256").hexdigest() == digest
    elf = ELFFile(f)
    text = elf.get_section_by_name(".text")
    eh = elf.get_section_by_name(".eh_frame")
    rela = elf.get_section_by_name(".rela.dyn")
    slots = {va: target for va, kind, target in struct.iter_unpack("<QQq", rela.data())
             if kind == 8 and va in (0x64e0980, 0x64e0988)}
    assert slots == {0x64e0980: refill, 0x64e0988: reseed}
    ins = {}
    for start, size, fde in [(caller, 469, 0x1051374), (reseed, 349, 0xfd79e4)]:
        f.seek(eh["sh_offset"] + fde - eh["sh_addr"])
        length, back, delta, span = struct.unpack("<IIiI", f.read(16))
        assert (fde + 8 + delta, span) == (start, size)
        assert length >= 12 and fde + 4 - back in (0x103d604, 0xca6ed8)
        f.seek(text["sh_offset"] + start - text["sh_addr"])
        code = f.read(size)
        body = decode(code, start)
        ins.update(body)
        log.append(f"FDE {fde:#x} {start:#x}+{size} {len(body)} instructions "
                   + hashlib.sha256(code).hexdigest())
        if start == caller:
            threshold(body)
            bad = bytearray(code)
            bad[0x156216b - caller - 1] = 64
            try:
                threshold(decode(bytes(bad), caller))
            except AssertionError as err:
                assert str(err) == "cursor threshold"
                log.append("rejected mutated cmp rcx, 64")
            else:
                raise AssertionError("accepted corrupted split")

assert ins[0x15622b2].operands[0].imm == 0x5bb9340
for addr, target in [(0x15621d2, refill), (0x1562213, refill), (0x156221e, reseed),
                     (0x1562249, reseed), (0x5bb98d1, refill)]:
    i = ins[addr]
    assert i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
    slot = addr + i.size + i.disp
    assert slots[slot] == target
    log.append(f"{addr:#x} via {slot:#x} -> {target:#x}")

for addr, i in ins.items():
    if (0x156215c <= addr < 0x156225e or addr == 0x15622b2
            or 0x5bb98ae <= addr <= 0x5bb98d1 or 0x5bb9969 <= addr):
        log.append(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

# Translate the split load displacement, shift and cursor stores against
# the independently recorded refill outputs used by the Rust test.
row = Path("src/node115-rng-refill/tests/target_emulation.tsv").read_text().splitlines()[1].split()
assert row[:3] == ["v00", "0"*64, "0"*32]
a, b = (int(row[3][j:j+8], 16) for j in (0, 8))
last = (ins[0x1562192].disp - ins[0x156215c].disp) // 4
assert last == 63
split = (a << ins[0x1562233].operands[1].imm) | (0x80000000 + last)
empty = (b << 32) | a
test = (src / "tests/draw_u64.rs").read_text().replace("_", "")
for cursor, store, value in [(63, 0x1562224, split), (64, 0x156224f, empty)]:
    case = f"({cursor}, {ins[store].operands[1].imm}, {value:#x})"
    assert case in test
    log.append("cursor, next, pair " + case)

cmd = ["cargo", "+1.95.0", "test", "-j2", "--offline", "--locked", "--manifest-path",
       str(src / "Cargo.toml"), "--target-dir", "work/f11build", "--", "--test-threads=1"]
log.append(" ".join(cmd))
result = subprocess.run(cmd, check=True, stdout=subprocess.PIPE, text=True)
log.extend(line for line in result.stdout.splitlines() if line.startswith("test ") and line.endswith(" ... ok"))
output = "\n".join(log) + "\n"
path = packet / "offline.log"
if sys.argv[1:] == ["--write"]:
    path.write_text(output)
else:
    assert output == path.read_text(), "offline replay mismatch"
print(output, end="")
