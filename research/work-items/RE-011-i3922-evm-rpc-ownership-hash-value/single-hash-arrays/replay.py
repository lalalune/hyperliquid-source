"""Static single-hash parameter paths, Linux x86-64 #115. MIT."""
import hashlib
import sys
from pathlib import Path

import capstone

sys.path.insert(0, 'tools')
from elf_index import sections
from fde_extents import eh_frame_records

node = Path('artifacts/node/115/hl-node').read_bytes()
digest = hashlib.sha256(node).hexdigest()
if digest != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
    raise ValueError('target')
print(digest, sys.version.split()[0], capstone.__version__)
text = next(s for s in sections(node) if s['name'] == '.text')
offset = text['offset'] - text['address']
ends = {r['start']: r['end'] for r in eh_frame_records(node)[1]}
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
edges = {
    0x2d03c50: {0x2d03ea9: 0x2d0fc60},
    0x2d09990: {0x2d09be8: 0x2d0fc60},
    0x2d0b590: {0x2d0b7e8: 0x2d0fc60},
    0x2d0dfd0: {0x2d0e226: 0x2d0fc60},
    0x2d0fc60: {0x2d0fd42: 0x1d6b6b0},
    0x1d6b6b0: {0x1d6b737: 0x298e150},
    0x298e150: {0x298e285: 0x26944d0, 0x298e2b1: 0x1d77cf0},
    0x26944d0: {0x2694528: 0x1df1480, 0x2694568: 0x1df1480, 0x26945eb: 0x2697220},
    0x1df1480: {0x1df1523: 0x1d76380},
    0x1d76380: {0x1d7649a: 0x1d75ea0},
    0x1d75ea0: {},
}
for start in (0x1ec4460, 0x1e6e3c0, 0x1e74760, 0x1f16510):
    edges[start] = {start + 0x355: 0x298e150}
guards = {0x2694540: 'cmp r14, 0x20', 0x26945f2: 'mov edi, 0x21',
          0x1df157d: 'cmp rax, 0x100', 0x1df1591: 'cmp rax, 0x100'}
selected = [(0x2694528, 0x2694573), (0x26945e8, 0x26945fa),
            (0x1df14ed, 0x1df1533), (0x1df156e, 0x1df15a8),
            (0x1d75ec3, 0x1d75ed6), (0x1d75f05, 0x1d75f22),
            (0x1d75f55, 0x1d75f69), (0x1d76008, 0x1d76012), (0x1d76165, 0x1d7616e)]
controls = 0
for start, calls in edges.items():
    end = ends[start]
    body = node[offset + start:offset + end]
    print(hex(start), hex(end), hashlib.sha256(body).hexdigest())
    ins = {i.address: i for i in decoder.disasm(body, start)}
    if sum(i.size for i in ins.values()) != end - start:
        raise ValueError('incomplete decode')
    for va, i in ins.items():
        if va in calls or any(lo <= va < hi for lo, hi in selected):
            print(hex(va), i.bytes.hex(), f"{i.mnemonic} {i.op_str}".rstrip())
    expected = {va: f'call {dest:#x}' for va, dest in calls.items()}
    expected.update({va: op for va, op in guards.items() if start <= va < end})
    for va, op in expected.items():
        def matches(data):
            i = next(decoder.disasm(data, va), None)
            return i is not None and f'{i.mnemonic} {i.op_str}' == op
        raw = bytearray(ins[va].bytes)
        if not matches(raw):
            raise ValueError(hex(va))
        raw[-1] ^= 1
        if matches(raw):
            raise ValueError('mutation survived')
        controls += 1
if controls != 21:
    raise ValueError(controls)
print('PASS', len(edges), 'FDEs,', controls, 'instruction mutations rejected')
