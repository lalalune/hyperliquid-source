"""Static ELF-to-ELF pairing within Linux #115. Run from repository root."""
import hashlib
import re
import subprocess
from collections import Counter
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_REG_RIP, X86_OP_IMM, X86_OP_MEM

node = Path('artifacts/node/115/hl-node')
image = node.read_bytes()
digest = lambda b: hashlib.sha256(b).hexdigest()
assert digest(image) == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print(digest(image), cs.__version__)
print(subprocess.check_output(['readelf', '-v'], text=True).splitlines()[0])
sections = subprocess.check_output(['objdump', '-h', node], text=True)
row = next(r.split() for r in sections.splitlines() if ' .text ' in r)
size, va, _, offset = [int(v, 16) for v in row[2:6]]
frames = subprocess.check_output(['readelf', '-wf', node], text=True)
fde = {int(x, 16): int(y, 16) for x, y in re.findall(r'FDE .*pc=([a-f0-9]+)\.\.([a-f0-9]+)', frames)}
rela = {}
for line in subprocess.check_output(['readelf', '-rW', node], text=True).splitlines():
    parts = line.split()
    if len(parts) >= 4 and parts[2].startswith('R_X86_64'):
        rela[int(parts[0], 16)] = ' '.join(parts[2:])

pairs = [(0x558bb80, 0x5591ce0), (0x558c4f0, 0x558e680),
         (0x5591200, 0x558f9e0), (0x5591630, 0x5593810),
         (0x5588f30, 0x5588d90), (0x55883a0, 0x5588670),
         (0x559d110, 0x559c760)]
edges = dict(pairs + [(0x55806e0, 0x5580d10), (0x5af2180, 0x5af3990),
                      (0x5594110, 0x559d4c0), (0x559ac10, 0x559e900),
                      (0x5585290, 0x5582180), (0x5581cb0, 0x55817e0),
                      (0x5609df0, 0x5609fb0), (0x5900070, 0x58fc770),
                      (0x593b2f0, 0x593a7a0)])
fields = {0x14d8, 0x1520, 0x1618, 0x1340, 0x1338, 0x1330, 0x4e1f, 0x4640, 0x4638}
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True


def body(start):
    end = fde[start]
    assert va <= start < end <= va + size
    raw = image[start-va+offset:end-va+offset]
    ins = list(decoder.disasm(raw, start))
    assert sum(x.size for x in ins) == len(raw)
    starts = {x.address for x in ins}
    for x in ins:
        if x.group(cs.CS_GRP_JUMP) and x.operands[0].type == X86_OP_IMM:
            assert x.operands[0].imm in starts
    print('FDE', hex(start), hex(end), len(ins), digest(raw))
    return raw, ins


def classify(x, y):
    assert x.id == y.id and x.size == y.size
    if x.mnemonic == 'call' and x.operands[0].type == X86_OP_IMM:
        a, b = x.operands[0].imm, y.operands[0].imm
        assert a == b or (edges.get(a) == b and a in fde and b in fde)
        kind = 'same-call' if a == b else 'distinct-call'
        info = f'{a:x} {b:x}'
        pos = x.imm_offset
        assert x.imm_size == y.imm_size == 4 and y.imm_offset == pos
    else:
        pos = x.disp_offset
        assert x.disp_size == y.disp_size == 4 and y.disp_offset == pos
        mem, = [o.mem for o in x.operands if o.type == X86_OP_MEM]
        if mem.base == X86_REG_RIP:
            addr = x.address + x.size + x.disp
            assert addr == y.address + y.size + y.disp
            kind = 'slot-call' if x.mnemonic == 'call' else 'data'
            info = f'{addr:x} ' + rela.get(addr, 'static')
            if kind == 'slot-call':
                assert addr in rela
        else:
            assert x.disp in fields and x.disp - y.disp == 0xb70
            kind, info = 'layout', f'{x.disp:x} {y.disp:x}'
    assert x.bytes[:pos] == y.bytes[:pos] and x.bytes[pos+4:] == y.bytes[pos+4:]
    return kind, info, pos


totals = Counter()
for index, (left, right) in enumerate(pairs):
    raw, one = body(left)
    alt, two = body(right)
    assert len(raw) == len(alt) and len(one) == len(two)
    counts = Counter()
    hits = 0
    for x, y in zip(one, two):
        assert x.address - left == y.address - right and x.size == y.size
        if x.bytes == y.bytes:
            assert x.mnemonic != 'call'
            continue
        kind, info, pos = classify(x, y)
        print(f'{x.address:x} {y.address:x} {x.bytes.hex()} {y.bytes.hex()} +{pos}', kind, info)
        counts[kind] += 1
        hits += kind == 'slot-call' and info == '64e5130 R_X86_64_RELATIVE 420bdc0'
        if kind in ('layout', 'slot-call', 'same-call'):
            changed = bytearray(y.bytes)
            changed[pos] ^= 1
            try:
                classify(x, next(decoder.disasm(bytes(changed), y.address)))
            except AssertionError:
                counts['rejected'] += 1
            else:
                raise ValueError('operand corruption accepted')
    assert hits == (2 if index < 4 else 0)
    counts['length'] = len(raw)
    counts['instructions'] = len(one)
    counts['raw_equal'] = sum(a == b for a, b in zip(raw, alt))
    print('pair', dict(counts))
    totals.update(counts)
print('total', dict(totals))
for a, b in list(edges.items())[4:]:
    print('distinct destinations and FDE lengths', hex(a), fde[a]-a, hex(b), fde[b]-b)

# Resolve file-backed data only. No assumption about later writes.
import struct
segments = []
for line in subprocess.check_output(['readelf', '-lW', node], text=True).splitlines():
    words = line.split()
    if words[:1] == ['LOAD']:
        segments.append(tuple(int(words[i], 16) for i in (2, 1, 4)))


def read(addr, length):
    pos, = [off + addr-start for start, off, n in segments
            if start <= addr and addr+length <= start+n]
    return image[pos:pos+length]


def relative(addr):
    kind, value = rela[addr].split()
    assert kind == 'R_X86_64_RELATIVE'
    return int(value, 16)


for loc in (0x6483e20, 0x648b990, 0x64aa6c0, 0x64b6660):
    path = relative(loc)
    record = read(loc, 24)
    length, line, column = struct.unpack_from('<QII', record, 8)
    name = read(path, length)
    assert name.endswith(b'.rs')
    print('location', hex(loc), record.hex(), hex(path), digest(name),
          name.split(b'/')[-1].decode(), line, column)
for table, length in [(0x6484140, 32), (0x648c5f8, 32), (0x64aa698, 40)]:
    print('table', hex(table), read(table, length).hex())
    for slot in range(table, table+length, 8):
        if slot in rela:
            fn = relative(slot)
            print('slot', hex(slot), hex(fn), hex(fde.get(fn, 0)))
default = relative(0x64e71a8)
assert default == 0x64fd9b0 and read(default+0x3c, 1) == b'\0'
assert not any(default+0x35 <= p <= default+0x3c for p in rela)
print('file default', hex(default), read(default, 64).hex(), rela[default])
