"""Static #115 pair-selection proof. Run from repository root."""
import hashlib
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

EXPECTED_README_MD_EXACT = ['# RE-001 #3906 foundation 11 — two-word draw across refill', '', 'Linux x86-64 node #115 SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Base 0c37eee98081b1c3fe9656bb2b119c95d334ada4. MIT Rust changes in', '`src/node115-rng-buffer-selection/{src/lib.rs,tests/draw_u64.rs}`.', '', '## Observations', '', 'The thread-rng site census identified the sampler. Its caller FDE at', '0x1562120 is already registered as node115-fp-sampler-1562120. The assigned', 'crate exposed only u32 selection. Two calls to begin would advance cursor', '63 to 64 before a possible overflow, contrary to the following store order.', '', '* At 0x1562160 the caller reads the cursor at box+0x110. Unsigned below 63', '  stores cursor+2 and loads a qword from box+0x10+4*cursor. JAE then JNE', '  distinguish equality from larger values without modifying flags.', '* At equality 0x1562192 saves a dword at +0x10c in r15d. Both refill paths', '  leave the cursor untouched until normal return. At 0x1562224 the caller', '  writes 1 and forms (new[0] << 32) | saved. Above 63 the other continuation', '  at 0x156224f writes 2 and loads the new first qword. The remainder test', '  starting at 0x1562273 lies beyond draw_u64.', '* Each slow branch loads the counter at 0x64fff30 and tests remaining at', '  +0x158 and the sign of stored epoch minus counter at +0x160. Positive', '  remaining and clear sign subtract 256 and call through 0x64e0980 with', '  esi=6. Otherwise 0x64e0988 selects 0x5bb9850. Its failure and success', '  paths store epoch before checked subtraction (0x5bb98b2 and 0x5bb9990).', '  Only success first replaces remaining with base and installs the state.', '  Overflow branches to 0x5bb99a0. Neither caller cursor store precedes it.', '', '## Interpretation and limits', '', 'draw_u64 shares the existing selection and resume logic. Its closure supplies', 'the entropy outcome only when requested. The sole path dependency', 'node115-rng-refill supplies the existing four-block fallback. The std probe', 'still exercises the u32 interface. The adversarial, fallback, target_emulation,', 'target_init and target_refill tests remain unchanged. See sibling packets', 'RE-001-node115-rng-reseed-emulation and RE-001-node115-rng-refill-emulation', 'for earlier helper and vector evidence. The split comparison uses their', 'zero-input refill vector v00 and synthetic old words with bit 31 set.', '', 'BudgetOverflow models the checked failure before unwind. Synthetic budgets', 'and oversized cursors test branch behavior without asserting reachability.', 'No native panic, TLS/Rc, entropy acquisition, CPU dispatch or remainder', 'implementation here. No new registerable byte window or gate claim.', '', '## Evidence', '', 'Change types: non-ui', '', 'Test results: Boat Linux AMD64, Python 3.12.3, Capstone 5.0.7, pyelftools', '0.32, rustc 1.95.0. Replay from repository root with the pinned artifact.', '', '```sh', 'p=research/work-items/RE-001-node115-part-foundation-11-proof', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 "$p/verify.py"', '```', '', 'Proof of change: The verifier reads the two pinned pcrel FDE records,', 'checks contiguous decoding and local jump destinations, resolves RELATIVE', 'call slots, and rejects a copy with the split immediate changed to 64.', 'It translates selected operands and v00 to the two Rust test tuples and', 'runs the crate tests. Three new tests cover 63 buffered pairs, 15 refill', 'cases and four overflow cases. The comparison is static with manually', 'interpreted control flow. It does not execute target instructions or prove', 'a compiler match. Full suite and integration are deferred to the reviewer.', '', 'Runtime logs: [offline.log](offline.log) contains raw selected instruction', 'bytes, disassembly, hashes, resolved calls, comparison values, exact Cargo', 'command and passing test lines. Default replay checks the log byte for byte.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
    raise AssertionError('README.md exact mismatch')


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
