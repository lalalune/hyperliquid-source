#!/usr/bin/env python3
"""Static #115 ABI/CFG evidence replay; never executes captured code."""
import hashlib
import json
import struct
from pathlib import Path
import sys
from collections import Counter

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from byte_progress import compare
from fde_extents import fde_extents
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x2834a20, 0x2834e01
RECOVERED = [(START, END), (0x28dc570, 0x28dc6c3)]


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def no_overlap(windows):
    for w in windows:
        if w.get('target') == 'node115':
            require(not any(int(w['start']) < e and s < int(w['end']) for s, e in RECOVERED),
                    'helper overlaps registered ownership: ' + w['id'])


def semantic_body(body):
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    ins = list(md.disasm(body, START))
    require(sum(i.size for i in ins) == END - START, 'incomplete instruction decode')
    by = {i.address: i for i in ins}
    # Independent, manually reviewed semantic checkpoints, not generated expectations.
    checkpoints = {
        0x2834a2e: ('mov', 'r12, qword ptr [rdi + 0x18]'),
        0x2834a32: ('cmp', 'r12, -1'),
        0x2834a36: ('je', '0x2834df4'),
        0x2834a3f: ('mov', 'qword ptr [rsp + 0x10], rcx'),
        0x2834a47: ('lea', 'r13, [r12 + 1]'),
        0x2834a4c: ('mov', 'qword ptr [rdi + 0x18], r13'),
        0x2834a50: ('mov', 'byte ptr [rdi + 0x20], 0'),
        0x2834a65: ('mov', 'byte ptr [rax + rbp], 0x7b'),
        0x2834a7d: ('mov', 'byte ptr [rax + rbp], 0xa'),
        0x2834a88: ('mov', 'rax, qword ptr [r14 + 8]'),
        0x2834a91: ('mov', 'r15, qword ptr [r14 + 0x10]'),
        0x2834a98: ('je', '0x2834c59'),
        0x2834ae4: ('dec', 'r13'),
        0x2834ae7: ('jne', '0x2834ac0'),
        0x2834b29: ('mov', 'byte ptr [rax + rbp], 0x22'),
        0x2834b37: ('call', '0x25bf330'),
        0x2834b4d: ('mov', 'byte ptr [rax + rsi], 0x22'),
        0x2834b6c: ('mov', 'word ptr [rax + rsi], 0x203a'),
        0x2834b7a: ('mov', 'rax, qword ptr [rsp + 0x10]'),
        0x2834b7f: ('mov', 'rdi, qword ptr [rax]'),
        0x2834b82: ('lea', 'rsi, [rsp + 0x30]'),
        0x2834b87: ('call', '0x25fba40'),
        0x2834bc7: ('mov', 'byte ptr [r14 + 0x20], 1'),
        0x2834bcc: ('mov', 'qword ptr [r14 + 0x18], r12'),
        0x2834bdd: ('mov', 'byte ptr [rax + r13], 0xa'),
        0x2834bec: ('je', '0x2834ca3'),
        0x2834bf5: ('je', '0x2834c9f'),
        0x2834c33: ('dec', 'r12'),
        0x2834c36: ('jne', '0x2834c10'),
        0x2834cb0: ('mov', 'byte ptr [rax + r13], 0x7d'),
        0x2834cbc: ('xor', 'eax, eax'),
        0x2834ccc: ('ret', ''),
    }
    for va, expected in checkpoints.items():
        require(va in by and (by[va].mnemonic, by[va].op_str) == expected,
                f'semantic checkpoint changed at {va:#x}')
    edges = []
    for i in ins:
        if i.mnemonic.startswith('j'):
            require(i.op_str.startswith('0x'), 'unresolved helper jump')
            dst = int(i.op_str, 16)
            require(dst in by, 'branch leaves extent or lands in instruction')
            edges.append([i.address, dst])
    calls = Counter(i.op_str for i in ins if i.mnemonic == 'call')
    require(calls == Counter({'0x231e050': 10, '0x25bf330': 1, '0x25fba40': 1,
                             'r14': 1, 'rbp': 1, 'qword ptr [rip + 0x3caa94b]': 1,
                             'qword ptr [rip + 0x3caa71f]': 1}), 'call inventory drift')
    return len(ins), len(edges)


def switch_table(raw):
    require(len(raw) == 16, 'switch table length')
    targets = [0x5fc344 + v for v in struct.unpack('<4i', raw)]
    require(targets == [0x28dc584, 0x28dc5f3, 0x28dc5ac, 0x28dc5d4], 'switch discriminants drift')


def reject(fn, label):
    try:
        fn()
    except AssertionError:
        print('REJECT:', label)
        return
    raise AssertionError('negative control accepted: ' + label)


def main():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    require(hashlib.sha256(data).hexdigest() == TARGET, 'wrong #115 target')
    secs = sections(data)
    def read(va, end):
        sec = next(s for s in secs if s['address'] <= va and end <= s['address'] + s['size'])
        off = sec['offset'] + va - sec['address']
        return data[off:off + end - va]
    _, fdes, _ = fde_extents(data)
    fde_map = {(f['start'], f['end']): f for f in fdes}
    findings = json.loads((HERE / 'findings.json').read_text(encoding="utf-8"))
    require(findings['target_sha256'] == TARGET, 'findings target drift')
    for f in findings['functions']:
        require((f['start'], f['end']) in fde_map, 'not a complete FDE')
        actual = fde_map[f['start'], f['end']]
        require(all(actual[k] == v for k, v in f.items() if k != 'body_sha256'), 'FDE metadata drift')
        require(hashlib.sha256(read(f['start'], f['end'])).hexdigest() == f['body_sha256'], 'body drift')
    helper = read(START, END)
    counts = semantic_body(helper)
    # The caller passes payload address +8, key m, length 1, and tail-jumps.
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    caller = [(i.mnemonic, i.op_str) for i in md.disasm(read(0x28dc5d4, 0x28dc5f3), 0x28dc5d4)]
    require(caller == [('mov','rcx, rdi'), ('add','rcx, 8'),
        ('lea','rax, [rip - 0x22dda85]'), ('mov','edx, 1'), ('mov','rdi, rsi'),
        ('mov','rsi, rax'), ('pop','rbx'), ('jmp','0x2834a20')], 'caller ABI drift')
    require(read(0x5feb5d, 0x5feb5e) == b'm', 'caller key drift')
    table = read(0x5fc344, 0x5fc354)
    switch_table(table)
    caller_ins = {i.address: (i.mnemonic, i.op_str) for i in md.disasm(read(0x28dc570, 0x28dc6c3), 0x28dc570)}
    expected = {
        0x28dc571: ('mov', 'rax, qword ptr [rdi]'),
        0x28dc574: ('lea', 'rdx, [rip - 0x22e0237]'),
        0x28dc57b: ('movsxd', 'rax, dword ptr [rdx + rax*4]'),
        0x28dc57f: ('add', 'rax, rdx'), 0x28dc582: ('jmp', 'rax'),
        0x28dc5a3: ('lea', 'rsi, [rip - 0x22ddc1b]'),
        0x28dc5cb: ('lea', 'rsi, [rip - 0x22ddc44]'),
        0x28dc612: ('lea', 'rsi, [rip - 0x22dddfe]'),
        0x28dc619: ('mov', 'edx, 1'),
        0x28dc621: ('call', '0x25bf330'),
    }
    for va, instruction in expected.items():
        require(caller_ins.get(va) == instruction, f'caller dispatch changed at {va:#x}')
    for va, literal in [(0x5fe98f,b'e'), (0x5fe81b,b'n'), (0x5fe98e,b't')]:
        require(read(va, va+1) == literal, 'unit variant literal drift')
    bad_table = bytearray(table); bad_table[0] ^= 1
    reject(lambda: switch_table(bytes(bad_table)), 'caller discriminant table')
    require(read(0x5f1383, 0x5f1383+200) == ''.join(f'{i:02d}' for i in range(100)).encode(),
            'decimal pair table drift')
    reg = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))['windows']
    no_overlap(reg)
    # Independently inspect the same sibling interval schemas as the failed census.
    for pattern in ('*/records.json', '*/census.json'):
        for path in (ROOT / 'research/work-items').glob(pattern):
            if not (path.parent / 'MANIFEST.sha256').is_file():
                continue
            value = json.loads(path.read_text(encoding="utf-8"))
            rows = value if isinstance(value, list) else value.get('windows', value.get('records', []))
            if not isinstance(rows, list):
                continue
            def coord(v):
                if isinstance(v, int): return v
                if isinstance(v, str):
                    try: return int(v, 16)
                    except ValueError: return None
                return None
            for row in rows:
                if not isinstance(row, dict): continue
                a = coord(row.get('start_va', row.get('start', row.get('vaddr'))))
                b = coord(row.get('end_va', row.get('end')))
                if a is None: continue
                if b is None:
                    size = row.get('size', row.get('size_bytes', row.get('bytes')))
                    if isinstance(size, int) and size > 0: b = a + size
                if b is not None and b > a:
                    require(not any(a < e and s < b for s, e in RECOVERED), 'sibling helper overlap: ' + str(path.relative_to(ROOT)))
    # Bind the original blocker to focused current records, without registry-wide hashes or Git.
    for entry in json.loads((HERE / 'blocker-records.json').read_text(encoding="utf-8")):
        r = entry['record']
        rows = json.loads((ROOT / entry['path']).read_text(encoding="utf-8"))['records']
        require(r in rows, 'focused blocker record changed')
        n = r['end'] - r['start']
        bodies = (ROOT / entry['path']).with_name('bodies.bin').read_bytes()
        source = bodies[r['source_offset']:r['source_offset'] + n]
        require(hashlib.sha256(source).hexdigest() == r['source_body_sha256'], 'blocker source drift')
        require(compare(source, read(r['start'], r['end']), r['relocations'])['relocation_qualified'],
                'focused blocker no longer matches target outside relocations')
        require((r['start'], r['end']) in fde_map, 'blocker extent not an actual FDE')
        if 'target_body_sha256' in r:
            require(hashlib.sha256(read(r['start'], r['end'])).hexdigest() == r['target_body_sha256'],
                    'blocker target bytes drift')
    for va, label in [(0x2834a35, 'overflow sentinel'), (0x2834b70, 'colon-space output'),
                      (0x2834b81, 'late payload dereference'), (0x2834ae8, 'indent loop edge')]:
        bad = bytearray(helper); bad[va - START] ^= 1
        reject(lambda: semantic_body(bytes(bad)), label)
    reject(lambda: require((START, END-1) in fde_map, 'truncated extent'), 'FDE truncation')
    reject(lambda: no_overlap([{'target':'node115','id':'mutation','start':START+1,'end':END+1}]),
           'new conflicting ownership')
    reject(lambda: require(hashlib.sha256(data[:-1]).hexdigest() == TARGET, 'wrong target'),
           'target truncation')
    print(f'PASS: #115 helper ABI/CFG: {END-START} bytes, {counts[0]} instructions, '
          f'{counts[1]} branch edges; 339-byte four-variant caller recovered; 8 negative controls; zero registry overlap')
    print('Census regression remains unresolved; no compiled equivalence or full-scope gate claimed.')


if __name__ == '__main__':
    main()
