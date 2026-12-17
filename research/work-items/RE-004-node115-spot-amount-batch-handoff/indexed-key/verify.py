import hashlib
import platform
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs

elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(elf).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print(digest, platform.python_version(), cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {}
for start, end in [(0x3c087b0, 0x3c08902), (0x3ed2180, 0x3ed2274), (0x3ed2280, 0x3ed2374)]:
    cursor = start
    for i in md.disasm(elf[start-4096:end-4096], start):
        assert cursor == i.address
        ops[cursor] = i
        print(hex(cursor), i.bytes.hex(), i.mnemonic, *i.op_str.split())
        cursor += i.size
    assert cursor == end

for pc, target in [(0x3c087f4, 0x47172c0), (0x3c08871, 0x47172c0),
                   (0x3c08802, 0x3ed2180), (0x3c0887f, 0x3ed2280)]:
    assert ops[pc].mnemonic == 'call' and ops[pc].operands[0].imm == target

# Static projection of each mask loop. Use frozen #115 return words,
# native byte offsets and reverse bucket addressing.
vectors = [tuple(map(int, s.split())) for s in Path(
    'research/work-items/RE-014-u64-key-hash-115/target-smoke.tsv').read_text().splitlines()]
M = 2**64-1
layouts = []
for pc, cmp_pc in [(0x3ed2180, 0x3ed21ff), (0x3ed2280, 0x3ed2303)]:
    assert ops[pc+0x55].mnemonic == 'tzcnt'
    assert ops[pc+0x72].operands[0].imm == pc+0xd4
    assert ops[pc+0x9a].operands[0].imm == pc+0xc2
    stride = (1 + ops[pc+0x79].operands[1].mem.scale) * ops[cmp_pc].operands[1].mem.scale
    if pc == 0x3ed2280:
        stride <<= ops[pc+0x7d].operands[1].imm
    fields = [ops[cmp_pc].disp] + ([ops[0x3c0881c].disp] if stride == 24 else
                                   [ops[0x3c088a4].disp, ops[0x3c088ac].disp])
    width = ops[pc+0x3f].operands[1].size
    shift = ops[pc+0x12].operands[1].imm
    delta = ops[pc+0xa2].operands[1].imm
    layouts.append((stride, fields, width, shift, delta))
print('layouts', layouts)


def fixture(vec, row, mode):
    a, b, key, h = vec
    rows = [[key ^ 1] + [0]*(len(row)-1), row]
    n = 128
    controls = [128]*n
    slots = [0]*n
    start = h % n
    tag = h >> 57
    if mode in ('single', 'empty'):
        rows = [row] if mode == 'single' else []
        controls = slots = []
    else:
        # Include deleted groups, collision, candidate after empty and wrap.
        offset = {'late': 96, 'third': 48, 'next': 16}.get(mode, 0)
        j = (start + offset) % n
        if offset >= 48:
            controls[(start+32)%n] = 255
        controls[j] = tag
        controls[(j+1)%n] = 255
        controls[(j+15)%n] = tag ^ int(mode == 'miss')
        slots[(j+15)%n] = 2 if mode == 'bad' else 1
        if mode == 'stop':
            controls[(start+15)%n] = 128
            controls[(start+16)%n] = tag
            slots[(start+16)%n] = 1
        if mode == 'cycle':
            controls = [128]*n
        controls += controls[:16]
    return (vec, rows, slots, controls)


def probe(table, layout, linear=False):
    ((_, _, key, h), rows, slots, ctrl) = table
    stride, fields, width, shift, delta = layout
    if len(rows) < 2:
        return rows[0] if rows else None
    data = bytearray(stride*len(rows))
    for j, row in enumerate(rows):
        for pos, value in zip(fields, row):
            struct.pack_into('<Q', data, j*stride+pos, value)
    memory = struct.pack('<'+'Q'*len(slots), *reversed(slots)) + bytes(ctrl)
    base = len(slots)*8
    for k in range(len(slots)//width):
        start = (h + delta*(k if linear else k*(k+1)//2)) % len(slots)
        group = memory[base+start:base+start+width]
        bits = sum(1 << i for i, c in enumerate(group) if c == h >> shift)
        while bits:
            lane = (bits & -bits).bit_length()-1
            bits &= bits-1
            offset = base - 8*(1+(start+lane)%len(slots))
            idx, = struct.unpack_from('<Q', memory, offset)
            if idx >= len(rows):
                return 'RowIndex'
            result = [struct.unpack_from('<Q', data, idx*stride+p)[0] for p in fields]
            if result[0] == key:
                return result
        if 255 in group:
            return None
    return 'InvalidTable'


def expected(tables, linear=False):
    for table, layout in zip(tables, layouts):
        found = probe(table, layout, linear)
        if isinstance(found, str):
            return found
        if found is None:
            return '@1'
    base = tables[0][0][2]
    link, first, second = found
    if base not in (first, second):
        return '@1'
    return '#' + str(min(M-100000000, link*10+int(base != first)))


def encode(t):
    ((a,b,_,_), rows, slots, ctrl) = t
    return [a,b,len(rows),*sum(rows, []),len(slots),*slots,len(ctrl),*ctrl]


inputs, answers, mutant = [], [], []
modes = 'single empty hit late third next miss bad stop cycle'.split()
for i, v in enumerate(vectors):
    w = vectors[(i+9)%len(vectors)]
    base, link = v[2], w[2]
    for x in modes:
        for y in modes:
            side = i%4
            tables = (fixture(v, [base, link], x),
                      fixture(w, [link, base ^ (side & 1), base ^ (side >> 1)], y))
            inputs.append(' '.join(map(str, [base, *encode(tables[0]), *encode(tables[1])])))
            answers.append(expected(tables))
            mutant.append(expected(tables, True))
raw = ('\n'.join(inputs)+'\n').encode()
out = subprocess.check_output([sys.argv[1]], input=raw)
got = out.decode().splitlines()
assert len(got) == len(answers)
for j, (a,b) in enumerate(zip(answers, got)):
    assert a == b, (j,a,b)
bad = sum(a != b for a,b in zip(mutant,got))
assert bad
print('matched', len(got), 'linear stride mismatches', bad,
      'input/output sha256', hashlib.sha256(raw).hexdigest(), hashlib.sha256(out).hexdigest())
