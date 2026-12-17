"""Compare the two native split graphs. No compiler placement implied."""
import hashlib
import json
import re
import subprocess
from pathlib import Path

import capstone as cs
from capstone.x86 import X86_REG_RIP, X86_OP_IMM, X86_OP_MEM

binary = Path('artifacts/node/115/hl-node')
sha = lambda raw: hashlib.sha256(raw).hexdigest()
data = binary.read_bytes()
target = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
assert __debug__ and sha(data) == target


def elf(flag):
    return subprocess.check_output(['readelf', flag, binary], text=True)


text = next(l.split() for l in elf('-WS').splitlines() if ' .text ' in l)
va, offset, length = [int(x, 16) for x in text[3:6]]
ends = {int(a, 16): int(b, 16) for a, b in re.findall(
    r'pc=(\w+)\.\.(\w+)', elf('-wf'))}
slots = {int(l.split()[0], 16): l.rstrip() for l in elf('-Wr').splitlines()
         if re.match('^0+64df', l)}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
pairs = {
    0x4de4560: 0x4de55d0, 0x5b7e150: 0x5b8e9b0, 0x5252bc0: 0x52546f0,
    0x4df2940: 0x4df36d0, 0x5b193f0: 0x5b19d00, 0x51c0b00: 0x51c0e20,
    0x57ddf80: 0x57df480, 0x5b4ba30: 0x5b4dcf0, 0x57dd040: 0x57dec00,
    0x5b17a60: 0x5b18f10,
}


def body(a):
    assert va <= a < ends[a] <= va + length
    raw = data[a-va+offset:ends[a]-va+offset]
    rows = list(md.disasm(raw, a))
    assert sum(i.size for i in rows) == len(raw)
    return raw, rows


def check(a, b, left, right):
    edges = []
    for i, j in zip(left, right, strict=True):
        assert i.address-a == j.address-b and i.size == j.size
        assert i.mnemonic == j.mnemonic
        op = i.operands[0] if i.operands else None
        if i.group(cs.CS_GRP_CALL) or i.group(cs.CS_GRP_JUMP):
            if op.type == X86_OP_IMM:
                u, v = op.imm, j.operands[0].imm
                if a <= u < ends[a]:
                    assert u-a == v-b and i.bytes == j.bytes
                    continue
                kind = 'direct'
                assert i.imm_size == j.imm_size == 4
                assert v == pairs.get(u, u)
            elif op.type != X86_OP_MEM:
                assert i.bytes == j.bytes
                edges.append([hex(i.address), hex(j.address), 'register', i.op_str])
                continue
            else:
                kind = 'slot'
        else:
            kind = 'data'
        if kind != 'direct':
            if not any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP
                       for o in i.operands):
                assert kind == 'data' and i.bytes == j.bytes
                continue
            assert i.disp_size == j.disp_size == 4
            u, v = (x.address+x.size+x.disp for x in (i, j))
            assert u == v
        assert i.bytes[:-4] == j.bytes[:-4]
        edges.append([hex(i.address), hex(j.address), kind, hex(u), hex(v),
                      i.bytes.hex(), j.bytes.hex(), slots.get(u)])
    return edges


results = []
seen = {next(iter(pairs))}
for a, b in pairs.items():
    assert a in seen
    x, left = body(a)
    y, right = body(b)
    edges = check(a, b, left, right)
    seen.update(int(e[3], 16) for e in edges if e[2] == 'direct')
    diff = [k for k, (i, j) in enumerate(zip(x, y, strict=True)) if i != j]
    # Change a non-address byte and independently retarget each operand.
    tests = [0] + [int(e[1], 16)-b+len(bytes.fromhex(e[6]))-1
                   for e in edges if e[2] != 'register']
    for k in tests:
        bad = bytearray(y)
        bad[k] ^= 1
        try:
            check(a, b, left, list(md.disasm(bad, b)))
        except (AssertionError, ValueError):
            continue
        raise ValueError((hex(b), k))
    results.append(dict(left=hex(a), right=hex(b), size=len(x), raw_equal=x == y,
                        hashes=[sha(x), sha(y)], instructions=len(left),
                        differing_offsets=diff, edges=edges, rejected_offsets=tests))
print(json.dumps(dict(target=target, kind='native vs native', capstone=cs.__version__,
                      readelf=elf('--version').splitlines()[0], bodies=results), indent=2))
