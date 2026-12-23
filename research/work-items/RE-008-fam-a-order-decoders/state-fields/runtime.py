#!/usr/bin/env python3
"""Two forms of node #115 `Exchange`: the value the serde readers build and the value the node keeps.

Checks, in order, the instructions that show:
  1. the Exchange map reader 0x1850600 copies the `HyperEvm` reader's 0xbb8-byte value to +0x1108 of its
     result and stores the fields after it 0x1b20 lower than the abci hash builder's offsets
     (e.g. `pvs` hash offset 0x4240 -> 0x2720, the flags 0x42ac.. -> 0x278c.., `pmi` 0x42b0 -> 0x2790);
  2. 0x3c13610 converts a boxed read value (freed with size 0x27a8) by calling 0x3c2e860 and boxes the result
     in 0x42c8 bytes;
  3. 0x3c2e860 passes the read `HyperEvm` (+0x1108) to 0x434b9f0 and copies its 0x26d8-byte result to +0x1108;
  4. 0x434b9f0 restores an EVM database (0x44681e0, 0x1b20 bytes) and places the read block and the two block
     contexts (0x378, 0x3b0, 0x3b0 bytes from +0x0, +0x388, +0x738) at +0x1b40, +0x1ec8 and +0x2278.
Prints every matched instruction; exits non-zero if one is missing.   python3 runtime.py > runtime.txt
"""
import importlib.util, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

ROOT = Path(__file__).resolve().parents[4]
spec = importlib.util.spec_from_file_location('alt_state_census', ROOT / 'research/work-items/RE-008-alt-state-decoders/census.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
t = base.Target()
md = Cs(CS_ARCH_X86, CS_MODE_64)

FACTS = [
    (0x1850600, 'Exchange map reader', [
        'call 0x18d0d90', 'lea rdi, [rbx + 0x1108]', 'mov edx, 0xbb8', 'mov dword ptr [rbx + 0x27a1], eax',
        'movups xmmword ptr [rbx + 0x2791], xmm0', 'mov edx, 0x10e8', 'mov qword ptr [rbx + 0x10e8], rax',
        'mov qword ptr [rbx + 0x10f8], r12', 'mov qword ptr [rbx + 0x1cc0], r14',
        'mov byte ptr [rbx + 0x278c], al', 'mov byte ptr [rbx + 0x278f], al', 'mov byte ptr [rbx + 0x2790], al']),
    (0x3c13610, 'box conversion', [
        'call qword ptr [rip + 0x28d5fc5]', 'mov edi, 0x42c8', 'mov edx, 0x42c8', 'mov esi, 0x27a8']),
    (0x3c2e860, 'Exchange conversion', [
        'lea rsi, [r14 + 0x1108]', 'call 0x434b9f0', 'lea rdi, [rbx + 0x1108]', 'mov edx, 0x26d8',
        'mov qword ptr [rbx + 0x37e0], rax']),
    (0x434b9f0, 'HyperEvm conversion', [
        'call 0x38b3830', 'call 0x44681e0', 'mov edx, 0x1b20', 'lea rdi, [rbx + 0x1b40]', 'mov edx, 0x378',
        'lea rdi, [rbx + 0x1ec8]', 'mov edx, 0x3b0', 'lea rsi, [r14 + 0x388]', 'lea rdi, [rbx + 0x2278]',
        'mov edx, 0x3b0', 'lea rsi, [r14 + 0x738]', 'mov edx, 0x1b40']),
]
# 0x3c13610 calls 0x3c2e860 through the GOT slot at 0x64e9630
GOT = {0x64e9630: 0x3c2e860}
ok = True
for start, what, want in FACTS:
    body = t.read(start, t.fde[start] - start)
    ins = [(i.address, f'{i.mnemonic} {i.op_str}') for i in md.disasm(body, start)]
    k = 0
    print(f'# {start:#x} {what} ({len(body):#x} bytes)')
    for a, s in ins:
        if k < len(want) and s == want[k]:
            print(f'{a:#x} {s}'); k += 1
    if k < len(want):
        print(f'MISSING after {k}: {want[k]}'); ok = False
slot = 0x3c13665 + 6 + 0x28d5fc5
print(f'# GOT slot of the call at 0x3c13665: {slot:#x} -> {GOT.get(slot, 0):#x}')
ok &= slot in GOT
sys.exit(0 if ok else 1)
