#!/usr/bin/env python3
"""Static #115 ABCI newtype CFG proof. Run from repository root; executes no ELF."""
import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress
from elf_index import sections, unwind_index
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x52f88e0, 0x52f8b84
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def decode(raw, start):
    return {i.address: (i.mnemonic, i.op_str) for i in MD.disasm(raw, start)}


def semantics(raw):
    """Instruction/edge assertions independent of the archived body hash."""
    d = decode(raw, START)
    expected = {
        0x52f8901: ('cmp', 'rcx, 0xa'),
        0x52f8905: ('jne', '0x52f8928'),
        0x52f8907: ('movabs', 'rax, 0x757274537478455f'),
        0x52f8911: ('xor', 'rax, qword ptr [rdx]'),
        0x52f8914: ('movzx', 'ecx, word ptr [rdx + 8]'),
        0x52f8918: ('xor', 'rcx, 0x7463'),
        0x52f891f: ('or', 'rcx, rax'),
        0x52f8922: ('je', '0x52f8a2e'),
        0x52f8928: ('cmp', 'byte ptr [r14 + 0xc], 2'),
        0x52f892d: ('jne', '0x52f8973'),
        0x52f8957: ('mov', 'byte ptr [rax + rsi], 0x94'),
        0x52f8996: ('mov', 'byte ptr [rax + rsi], 0x94'),
        0x52f892f: ('movsd', 'xmm0, qword ptr [r15]'),
        0x52f899f: ('movsd', 'xmm0, qword ptr [r15]'),
        0x52f89b2: ('movsd', 'xmm0, qword ptr [r15 + 8]'),
        0x52f89c6: ('movsd', 'xmm0, qword ptr [r15 + 0x10]'),
        0x52f89da: ('movsd', 'xmm0, qword ptr [r15 + 0x18]'),
        0x52f896c: ('je', '0x52f89b2'),
        0x52f896e: ('jmp', '0x52f8a21'),
        0x52f89b0: ('jne', '0x52f8a21'),
        0x52f89c4: ('jne', '0x52f8a21'),
        0x52f89d8: ('jne', '0x52f8a21'),
        0x52f89ec: ('jne', '0x52f8a21'),
        0x52f8a21: ('mov', 'qword ptr [rbx], rbp'),
        0x52f8a24: ('mov', 'qword ptr [rbx + 8], rax'),
        0x52f8a28: ('mov', 'qword ptr [rbx + 0x10], rdx'),
        0x52f8a2e: ('add', 'rbp, 2'),
        0x52f8a40: ('mov', 'qword ptr [rbx + 0x10], 0x15'),
        0x52f89ee: ('mov', 'qword ptr [rsp + 0x10], rbp'),
        0x52f8a0a: ('mov', 'dword ptr [rsp + 0x30], 4'),
        0x52f8a60: ('lea', 'rax, [rsi + rsi]'),
        0x52f8a64: ('cmp', 'rax, 9'),
        0x52f8a68: ('mov', 'r13d, 8'),
        0x52f8a6e: ('cmovae', 'r13, rax'),
        0x52f8aee: ('lea', 'rax, [rsi + rsi]'),
        0x52f8af2: ('cmp', 'rax, 9'),
        0x52f8af6: ('mov', 'r13d, 8'),
        0x52f8afc: ('cmovae', 'r13, rax'),
        0x52f8a95: ('jne', '0x52f8b25'),
        0x52f8b23: ('je', '0x52f8b43'),
        0x52f8b28: ('mov', 'qword ptr [rbx + 8], 0'),
        0x52f8b30: ('movabs', 'rax, 0x2600000003'),
    }
    for va, pair in expected.items():
        require(d.get(va) == pair, f'semantics at {va:#x}: {d.get(va)} != {pair}')
    calls = {va: int(op, 16) for va, (mn, op) in d.items() if mn == 'call'}
    require(calls == {**{a: 0x4e380c0 for a in (0x52f8963, 0x52f89a7, 0x52f89bb, 0x52f89cf, 0x52f89e3)},
                     0x52f8a1a: 0x5324f50, 0x52f8a8b: 0x5963650,
                     0x52f8b19: 0x5963650, 0x52f8ad9: 0x5963a10,
                     0x52f8b75: 0x5963a10}, 'callee closure changed')
    for a in (0x52f8968, 0x52f89ac, 0x52f89c0, 0x52f89d4, 0x52f89e8):
        require(d[a] == ('cmp', 'rax, 2'), 'writer success predicate')
    insns = list(MD.disasm(raw, START))
    require(sum(i.size for i in insns) == END - START == len(raw), 'incomplete extent/decode')
    graph = {}
    for i in insns:
        nxt = i.address + i.size
        if i.mnemonic == 'ret':
            edges = []
        elif i.mnemonic.startswith('j'):
            edges = [int(i.op_str, 16)] + ([] if i.mnemonic == 'jmp' else [nxt])
        else:
            edges = [nxt]
        require(all(a in d for a in edges), 'branch/fallthrough outside instruction boundaries')
        graph[i.address] = edges
    reached, todo = set(), [START]
    while todo:
        a = todo.pop()
        if a not in reached:
            reached.add(a)
            todo.extend(graph[a])
    require(reached == set(d), 'unreachable or omitted instructions')
    require([a for a, (m, _) in d.items() if m == 'ret'] == [0x52f8a59], 'return closure')
    return len(d), len(calls)


def ownership(windows):
    overlaps = [w['id'] for w in windows if w['target'] == 'node115' and w['start'] < END and START < w['end']]
    require(not overlaps, 'candidate already registered: ' + str(overlaps))
    for a in (0x5480950, 0x5481900):
        owners = [w for w in windows if w['target'] == 'node115' and w['start'] <= a < w['end']]
        require(len(owners) == 1 and owners[0]['component'] == 'abci' and not owners[0].get('dependency'), 'ABCI caller ownership')


def rejects(fn, label):
    try:
        fn()
    except (ValueError, KeyError):
        return label
    raise ValueError('negative control accepted: ' + label)


def main():
    for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
        sha, name = line.split('  ', 1)
        require(hashlib.sha256((PACKET / name).read_bytes()).hexdigest() == sha, 'manifest: ' + name)
    b = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(b).hexdigest() == SHA, 'target identity')
    ss = sections(b)
    def read(a, n):
        matches = [s for s in ss if s['type'] != 8 and s['address'] <= a and a + n <= s['address'] + s['size']]
        require(len(matches) == 1, 'ambiguous or absent ELF mapping')
        s = matches[0]
        o = s['offset'] + a - s['address']
        return b[o:o+n]
    records = json.loads((PACKET / 'records.json').read_text())
    require(records['target_sha256'] == SHA, 'record target')
    ss2, header = unwind_index(b)
    _, fdes = eh_frame_records(b, ss2)
    indexed = {(r['start'], r['fde']) for r in header}
    bounds = {(r['start'], r['end']) for r in fdes if (r['start'], r['fde']) in indexed}
    for f in records['fdes']:
        require((int(f['start_va'], 16), int(f['end_va'], 16)) in bounds, 'FDE extent')
    require((START, END) in bounds, 'candidate FDE')
    for r in records['ranges']:
        raw = read(r['start'], r['end'] - r['start'])
        require(hashlib.sha256(raw).hexdigest() == r['sha256'], 'range digest')
        observed = [dict(va=i.address, hex=i.bytes.hex(), mnemonic=i.mnemonic, operands=i.op_str) for i in MD.disasm(raw, r['start'])]
        require(observed == r['instructions'], 'instruction archive')
        require(sum(len(bytes.fromhex(i['hex'])) for i in observed) == len(raw), 'partial range')
    for r in records['literals']:
        require(read(r['va'], len(bytes.fromhex(r['hex']))) == bytes.fromhex(r['hex']), 'literal')
    # Independent call/literal relationships, not labels from earlier packets.
    for site, dest in ((0x5480b7a, 0x56795d0), (0x5481b2a, 0x56795d0), (0x567971c, START)):
        raw = read(site, 5)
        require(raw[0] == 0xe8 and site + 5 + struct.unpack('<i', raw[1:])[0] == dest, 'caller edge')
    for site, dest, value in ((0x56796d4, 0x928f96, b'rates'), (0x5679705, 0x929be6, b'FeeRateMapSerde'), (0x52f8a35, 0x9205ed, b'expected i8 and bytes')):
        raw = read(site, 7)
        require(site + 7 + struct.unpack('<i', raw[-4:])[0] == dest and read(dest, len(value)) == value, 'literal edge')
    raw = read(START, END - START)
    counts = semantics(raw)
    windows = byte_progress.load_registry(ROOT, ROOT / 'research/byte-windows.json')['windows']
    ownership(windows)
    controls = []
    # Semantic checks run on mutated function bytes without the digest guard.
    changes = [('array width', 0x52f895a, 0x95), ('field order', 0x52f89b7, 0x10),
               ('extension length', 0x52f8904, 9), ('extension name', 0x52f8909, 0x60),
               ('error branch inversion', 0x52f89c4, 0x74), ('growth threshold', 0x52f8a67, 8),
               ('callee displacement', 0x52f8964, raw[0x52f8964 - START] ^ 1)]
    for label, va, value in changes:
        changed = bytearray(raw); changed[va - START] = value
        controls.append(rejects(lambda: semantics(bytes(changed)), label))
    controls.append(rejects(lambda: semantics(raw[:-1]), 'truncated extent'))
    changed = copy.deepcopy(windows)
    changed.append(dict(id='synthetic-overlap-control', target='node115', start=START+1, end=END))
    controls.append(rejects(lambda: ownership(changed), 'current registry overlap'))
    changed = copy.deepcopy(windows)
    for w in changed:
        if w['target'] == 'node115' and w['start'] == 0x5480950:
            w['component'] = 'fees'
    controls.append(rejects(lambda: ownership(changed), 'wrong caller ownership'))
    body_rejections = 0
    for i in range(len(raw)):
        changed = bytearray(raw); changed[i] ^= 1
        require(hashlib.sha256(changed).hexdigest() != records['ranges'][0]['sha256'], 'body mutation accepted')
        body_rejections += 1
    print(json.dumps(dict(status='PASS', target_sha256=SHA, function=[hex(START), hex(END)],
                          instructions=counts[0], direct_calls=counts[1],
                          semantic_and_ownership_controls=controls, body_mutations_rejected=body_rejections,
                          registered_overlap=0, target_executed=False, implementation_equivalence=False), indent=2, sort_keys=True))


if __name__ == '__main__':
    main()
