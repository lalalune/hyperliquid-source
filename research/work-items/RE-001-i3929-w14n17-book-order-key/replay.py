#!/usr/bin/env python3
"""Static #115 BookOrderKey name adapter recovery; never executes target code."""
import bisect
import hashlib
import json
import struct
import sys
from pathlib import Path
import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import fde_extents

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x23cd2b0, 0x23cd2c1
NAME, HELPER = 0x5ed6a2, 0x17d0760

def require(ok, message):
    if not ok:
        raise AssertionError(message)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def identity(b):
    require(sha(b) == DIGEST, 'target identity')

def disassemble(b, va):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    return [(i.address, i.size, i.mnemonic, i.op_str) for i in md.disasm(b, va)]

def adapter(b):
    require(len(b) == END - START, 'adapter extent')
    require(b[:3] == bytes.fromhex('488d15') and b[7] == 0xb9 and b[12] == 0xe9,
            'adapter instruction forms')
    require(START + 7 + struct.unpack_from('<i', b, 3)[0] == NAME, 'name pointer')
    require(struct.unpack_from('<I', b, 8)[0] == 12, 'name length')
    require(END + struct.unpack_from('<i', b, 13)[0] == HELPER, 'tail target')
    require([(s, m) for _, s, m, _ in disassemble(b, START)] ==
            [(7, 'lea'), (5, 'mov'), (5, 'jmp')], 'complete instruction decode')

def no_overlap(rows):
    for s, e, label in rows:
        require(not (START < e and s < END), 'ownership overlap: ' + label)

def number(v):
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        return int(v, 16) if v.startswith('0x') else int(v)
    return None

def registry_rows():
    registry = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    windows = list(registry['windows'])
    for rel in registry.get('shards', []):
        windows.extend(json.loads((ROOT / rel).read_text(encoding="utf-8"))['windows'])
    return [(int(w['start']), int(w['end']), w['id']) for w in windows
            if w.get('target') == 'node115']

def sibling_rows():
    rows = []
    for pattern in ('*/records.json', '*/census.json'):
        for path in sorted((ROOT / 'research/work-items').glob(pattern)):
            if path.parent == HERE or not (path.parent / 'MANIFEST.sha256').is_file():
                continue
            data = json.loads(path.read_text(encoding="utf-8"))
            records = data if isinstance(data, list) else data.get('windows', data.get('records', []))
            if not isinstance(records, list):
                continue
            for r in records:
                if not isinstance(r, dict):
                    continue
                try:
                    s = number(r.get('start_va', r.get('start', r.get('vaddr'))))
                    e = number(r.get('end_va', r.get('end')))
                    size = r.get('size', r.get('size_bytes', r.get('bytes')))
                    if e is None and s is not None and isinstance(size, int):
                        e = s + size
                    if s is not None and e is not None and e > s:
                        rows.append((s, e, str(path.relative_to(ROOT))))
                except (ValueError, TypeError):
                    continue  # Non-address metadata rows; same admission scope as census.
    return rows

def reject(fn, *args):
    try:
        fn(*args)
    except AssertionError:
        return 1
    raise AssertionError('negative control was accepted: ' + fn.__name__)

def main():
    evidence = json.loads((HERE / 'findings.json').read_text(encoding="utf-8"))
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    identity(data)
    secs = sections(data)
    for coordinate in evidence['coordinates'].values():
        va = int(coordinate['va'], 16)
        sec = next(s for s in secs if s['name'] == coordinate['section'])
        require(sec['address'] <= va < sec['address'] + sec['size'], 'coordinate section')
        require(sec['offset'] + va - sec['address'] == int(coordinate['file_offset'], 16), 'VA/file mapping')
    def at(va, size, section=None):
        sec = next(s for s in secs if s['address'] <= va and va + size <= s['address'] + s['size']
                   and (section is None or s['name'] == section))
        off = sec['offset'] + va - sec['address']
        return data[off:off+size]
    _, fdes, _ = fde_extents(data)
    extents = {(f['start'], f['end']) for f in fdes if f['section'] == '.text'}
    def boundary(s, e):
        require((s, e) in extents, 'complete text FDE')
    boundary(START, END)
    body = at(START, END-START, '.text')
    adapter(body)
    require(body.hex() == evidence['adapter_hex'], 'retained bytes')
    require(sha(body) == evidence['adapter_sha256'], 'adapter hash')
    literal = at(NAME, 12, '.rodata')
    def name(b):
        require(b == b'BookOrderKey', 'literal bytes')
    name(literal)
    # The shared callee tests length 10 before testing the _ExtStruct sentinel.
    # This adapter passes length 12, so its first conditional takes 0x17d078b.
    prefix = at(HELPER, 45, '.text')
    require(prefix.hex() == evidence['helper_prefix_hex'], 'helper prefix')
    require(prefix[8:15] == bytes.fromhex('4883f90a751d48'), 'helper length branch')
    require(prefix[16:24] == b'_ExtStru' and prefix[34:36] == b'ct', 'extension sentinel')
    for r in evidence['callers']:
        boundary(r['caller_start'], r['caller_end'])
        b = at(r['caller_start'], r['caller_end']-r['caller_start'], '.text')
        require(sha(b) == r['sha256'], 'caller body hash')
        ins = next(i for i in disassemble(b, r['caller_start']) if i[0] == r['site'])
        require(ins[1:] == (5, 'call', hex(START)), 'instruction-aligned caller')
    owners = registry_rows()
    no_overlap(owners)
    siblings = sibling_rows()
    no_overlap(siblings)
    # Reproduce the blocker from exact focused current records and actual bytes,
    # without weakening, invoking or monkeypatching the original census verifier.
    a_path = ROOT / evidence['blocker']['wave2_path']
    b_path = ROOT / evidence['blocker']['sibling_path']
    a = next(r for r in json.loads(a_path.read_text(encoding="utf-8"))['records'] if r['start'] == 0x23ccbc0)
    b = next(r for r in json.loads(b_path.read_text(encoding="utf-8"))['records'] if r['start'] == 0x23ccbc0)
    require(a['end'] == b['end'] == 0x23ccd0e, 'blocker exact overlap')
    require(sha(at(a['start'], a['end']-a['start'], '.text')) == a['target_body_sha256'] ==
            evidence['blocker']['target_body_sha256'], 'blocker target bytes')
    require(any(s == a['start'] and e == a['end'] and label == 'node115-fp-ser2-risk-23ccbc0'
                for s,e,label in owners), 'current canonical ownership')
    controls = 0
    for i in range(len(body)):
        bad = bytearray(body); bad[i] ^= 1
        controls += reject(adapter, bad)
    controls += reject(adapter, body[:-1])
    controls += reject(adapter, body+b'\xcc')
    controls += reject(name, b'bookOrderKey')
    controls += reject(boundary, START, END-1)
    controls += reject(no_overlap, [(START, END, 'injected exact owner')])
    controls += reject(no_overlap, [(START-1, START+1, 'injected partial owner')])
    no_overlap([(START-1, START, 'left adjacent'), (END, END+1, 'right adjacent')])
    # Full-artifact digest rejects even a one-byte mutation outside this function.
    bad = bytearray(data); bad[-1] ^= 1
    controls += reject(identity, bad)
    print(json.dumps({'target_sha256': DIGEST, 'function': hex(START), 'bytes': len(body),
        'callers_verified': len(evidence['callers']), 'registry_windows_checked': len(owners),
        'sibling_intervals_checked': len(siblings), 'negative_controls_rejected': controls,
        'original_regression': 'still fails: sibling-record overlap',
        'full_scope_gates_changed': False}, indent=2))

if __name__ == '__main__':
    main()
