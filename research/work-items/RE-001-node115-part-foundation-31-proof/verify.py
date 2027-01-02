"""Static node #115 operand extraction and sparse non-null length vectors."""
from pathlib import Path
import hashlib
import struct
import sys
import subprocess

import capstone

packet = Path(__file__).resolve().parent
root = packet.parents[2]
sys.path.insert(0, str(root / 'tools'))
from checksum_selector2_rust import native_record, rol, MASK32

target = (root / 'artifacts/node/115/hl-node').read_bytes()
if not (hashlib.sha256(target).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
leaf, record = native_record(target)
print('RE-001 #3906 Linux x86-64 #115', record['target_sha256'], 'capstone', capstone.__version__)
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True
code = {}
for owner in record['owners']:
    start = int(owner['start'], 16)
    body = leaf.image.read(start, owner['bytes'])
    code.update((i.address, i) for i in cs.disasm(body, start))
    print('FDE', owner['start'], owner['end'], owner['sha256'])
# Check both successors of each conditional edge, including the stripe backedge.
pending = [leaf.START]
seen = set()
while pending:
    pc = pending.pop()
    if pc in seen:
        continue
    seen.add(pc)
    ins = code[pc]
    if not (leaf.START <= pc < leaf.END and ins.mnemonic != 'call'):
        raise AssertionError()
    if ins.mnemonic == 'ret':
        if not (pc + ins.size == leaf.END):
            raise AssertionError()
        continue
    if ins.group(capstone.CS_GRP_JUMP):
        pending.append(ins.operands[0].imm)
    if ins.mnemonic != 'jmp':
        pending.append(pc + ins.size)
if not (sum(code[a].size for a in seen) == 418):
    raise AssertionError()
print('leaf reachable instructions', len(seen))
for pc in [0x616bcbe, 0x616bcc2, 0x616bccc, 0x616bccf, 0x616bcd2, 0x616bcd6,
           0x61da8c4, 0x61da8c7, 0x61da8cc, 0x61da8d0, 0x61da8d8,
           0x61da8fe, 0x61da945, 0x61da948, 0x61da94a, 0x61da952,
           0x61da956, 0x61da95a, 0x61da962, 0x61da968, 0x61da972, 0x61da981]:
    i = code[pc]
    print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
if not (code[0x61da948].operands[0].imm == 0x61da8f8):
    raise AssertionError()
if not ([op.size for op in code[0x61da945].operands] == [8, 8]):
    raise AssertionError()
if not ([op.size for op in code[0x61da981].operands] == [4, 4]):
    raise AssertionError()

# A synthetic first stripe with zero post-addition values on every lane.
prefix = bytes.fromhex('e8c04c8dffffffff00000000173fb372')
for initial, word, scale in zip(leaf.initial_lanes, struct.unpack('<4I', prefix), leaf.p2):
    if not ((initial + word * scale) & MASK32 == 0):
        raise AssertionError()
print('first stripe', prefix.hex(), 'then zero stripes preserve all four zeros')
boundary = 1 << 32
suffix = bytes(range(1, 18))


def sparse_hash(size, tail):
    # Skip the invariant zero run. Only the stripe straddled by the end
    # of the input or the new suffix can contribute after the first stripe.
    lanes = [0] * 4
    if size < boundary:
        tail = bytes(size % 16)
    elif len(tail) >= 16:
        for j, word in enumerate(struct.unpack_from('<4I', tail)):
            lanes[j] = rol(word * leaf.p2[j] & MASK32, leaf.rotations[j]) * leaf.p1[j] & MASK32
        tail = tail[16:]
    if not (len(tail) == size % 16):
        raise AssertionError()
    v = (size + sum(rol(x, r) for x, r in zip(lanes, leaf.combine))) & MASK32
    for j in range(len(tail) // 4):
        word = int.from_bytes(tail[:4], 'little')
        v = rol((v + word * leaf.word_p3[j]) & MASK32, leaf.word_rot[j]) * leaf.word_p4[j] & MASK32
        tail = tail[4:]
    for j, byte in enumerate(tail):
        v = rol((v + byte * leaf.byte_p5[j]) & MASK32, leaf.byte_rot[j]) * leaf.byte_p1[j] & MASK32
    return leaf.finish(v)


expected = []
for delta in [-1, 0, 1, 4, 15, 16, 17]:
    n = boundary + delta
    tail = suffix[:max(delta, 0)]
    v = sparse_hash(n, tail)
    expected.append(f'vector {n} {v:08x}')
    if delta >= 0:
        if not (v != leaf.hash((prefix + b'\0')[:delta], 0)):
            raise AssertionError()
bad = sparse_hash(n, suffix[:-1] + b'\x10')
if not (bad != v):
    raise AssertionError()
print('flip bit 0 at offset 4294967312', f'{bad:08x}')
expected.append(f'vector corrupt {bad:08x}')
cmd = ['cargo', '+1.95.0', 'test', '--release', '--locked', '--offline', '-j2',
       '--manifest-path', 'src/node115-buffer-hash32/Cargo.toml',
       '--target-dir', 'work/f31/cargo', '--test', 'length_rollover',
       '--', '--ignored', '--nocapture']
print(' '.join(cmd))
result = subprocess.run(cmd, cwd=root, text=True, stdout=subprocess.PIPE, check=True)
print(result.stdout.strip())
actual = [line for line in result.stdout.splitlines() if line.startswith('vector ')]
if actual != expected:
    raise ValueError((expected, actual))
print('PASS 7 non-null lengths, 6 truncated-length controls, 1 changed suffix')
