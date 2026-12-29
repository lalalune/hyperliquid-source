#!/usr/bin/env python3
"""Static #115 decoder cleanup recovery; never executes captured code."""
import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections
from fde_extents import eh_frame_records
from foundation_lsda_call_site import decode_lsda
import capstone

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EXTENTS = {0x232dae0: 0x232dd2f, 0x2325ab0: 0x2325b64,
           0x22fb580: 0x22fb5e7, 0x22ff460: 0x22ff4b6}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def authenticate(data):
    require(hashlib.sha256(data).hexdigest() == SHA, 'target identity')


def recover(data):
    ss = sections(data)
    def read(va, size):
        s = next(s for s in ss if s['type'] != 8 and
                 s['address'] <= va and va + size <= s['address'] + s['size'])
        off = s['offset'] + va - s['address']
        return data[off:off + size]
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    fdes = eh_frame_records(data)[1]
    gcc = next(s for s in ss if s['name'] == '.gcc_except_table')
    functions = {}
    for start, end in EXTENTS.items():
        fs = [f for f in fdes if f['start'] == start]
        require(len(fs) == 1 and fs[0]['end'] == end, 'exact FDE extent')
        body = read(start, end - start)
        insns = list(md.disasm(body, start))
        require(sum(i.size for i in insns) == len(body), 'complete instruction decode')
        instructions = [[i.address, i.mnemonic, i.op_str] for i in insns]
        lsda = decode_lsda(read(gcc['address'], gcc['size']), fs[0]['lsda'], gcc['address'])
        boundaries = {i.address for i in insns}
        for site in lsda['call_sites']:
            pad = int(site['landing_pad'], 16)
            require(not pad or start + pad in boundaries, 'landing pad boundary')
            require(site['start_offset'] + site['byte_length'] <= end - start, 'call-site extent')
        functions[hex(start)] = dict(fde=fs[0], sha256=hashlib.sha256(body).hexdigest(),
                                    instructions=instructions, lsda=lsda)
    rel = next(s for s in ss if s['name'] == '.rela.dyn')
    slots = {}
    for offset in range(rel['offset'], rel['offset'] + rel['size'], 24):
        va, info, addend = struct.unpack_from('<QQq', data, offset)
        if va in (0x64e4f98, 0x64e4fa0, 0x64df4a0):
            slots[hex(va)] = {'type': info & 0xffffffff, 'addend': addend}
    require(len(slots) == 3, 'helper slot relocation closure')
    return {'target_sha256': SHA, 'functions': functions, 'slots': slots}


def semantics(r):
    fs = r['functions']
    def ins(addr, mnemonic, operand):
        rows = [i for f in fs.values() for i in f['instructions'] if i[0] == addr]
        require(rows == [[addr, mnemonic, operand]], f'instruction contract {addr:#x}')
    # Walker: live length, 16-byte stride, two atomic strong-count decrements.
    ins(0x2325ab8, 'mov', 'r15, qword ptr [rdi + 0x10]')
    ins(0x2325ae0, 'add', 'rbx, 0x10')
    ins(0x2325aed, 'lock dec', 'qword ptr [rax]')
    ins(0x2325afd, 'lock dec', 'qword ptr [rax]')
    ins(0x2325b4c, 'call', '0x22fb580')
    # Outer vector allocation uses capacity, not length, on both exits.
    for a in (0x22ff46c, 0x22ff496):
        ins(a, 'mov', 'rsi, qword ptr [rbx]')
    for a in (0x22ff478, 0x22ff4a2):
        ins(a, 'shl', 'rsi, 4')
    ins(0x22ff467, 'call', '0x2325ab0')
    ins(0x22ff472, 'je', '0x22ff48b')
    ins(0x22ff49c, 'je', '0x22ff4ae')
    ins(0x22ff4b1, 'call', '0x63f0a50')
    ins(0x232dd1c, 'call', '0x22ff460')
    # The first member's unwind releases the second, then the remaining elements.
    expected = {
        '0x2325ab0': [(71, 3, '0x67', 0), (83, 6, '0x84', 0),
                        (115, 9, '0x7e', 1), (149, 12, '0xae', 1), (161, 19, '0x0', 0)],
        '0x22ff460': [(7, 5, '0x33', 0), (12, 74, '0x0', 0)],
        '0x22fb580': [(16, 9, '0x3f', 0), (25, 55, '0x0', 0),
                       (80, 9, '0x61', 1), (89, 14, '0x0', 0)]}
    for key, want in expected.items():
        got = [(s['start_offset'], s['byte_length'], s['landing_pad'], s['action'])
               for s in fs[key]['lsda']['call_sites']]
        require(got == want, 'cleanup LSDA contract ' + key)


def ownership():
    registry = json.loads((ROOT / 'research/byte-windows.json').read_text(encoding="utf-8"))
    require(registry['targets']['node115']['sha256'] == SHA, 'registry target identity')
    windows = registry['windows']
    # No new registration: report live overlaps rather than inventing ownership.
    return {hex(a): [w['id'] for w in windows if a < w['end'] and w['start'] < e]
            for a, e in EXTENTS.items()}


def main():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    authenticate(data)
    recorded = json.loads((PACKET / 'findings.json').read_text(encoding="utf-8"))
    live = recover(data)
    require(live == recorded, 'focused evidence differs from current target')
    semantics(live)
    prior = json.loads((PACKET / 'prior-comparisons.json').read_text(encoding="utf-8"))
    current = json.loads((ROOT / 'research/work-items/RE-001-node115-foundation-fde-twins/windows.json').read_text(encoding="utf-8"))['records']
    for row in prior:
        require([r for r in current if r.get('id') == row['id']] == [row], 'focused prior comparison')
        require(row['target_body_sha256'] == live['functions'][hex(row['start'])]['sha256'], 'prior target body')
    rejected = []
    def reject(name, fn):
        try:
            fn()
        except ValueError:
            rejected.append(name)
        else:
            raise ValueError('accepted mutation: ' + name)
    reject('target-byte', lambda: authenticate(bytes([data[0] ^ 1]) + data[1:]))
    for addr, replacement in [(0x2325ae0, 'rbx, 8'), (0x22ff478, 'rsi, 3'),
                              (0x22ff467, '0x153deb0'), (0x22ff49c, '0x22ff48b')]:
        bad = copy.deepcopy(live)
        for f in bad['functions'].values():
            for i in f['instructions']:
                if i[0] == addr:
                    i[2] = replacement
        reject('semantic-operand-' + hex(addr), lambda: semantics(bad))
    bad = copy.deepcopy(live)
    bad['functions']['0x22ff460']['lsda']['call_sites'][0]['landing_pad'] = '0x0'
    reject('missing-unwind-cleanup', lambda: semantics(bad))
    bad = copy.deepcopy(live)
    bad['functions']['0x2325ab0']['lsda']['call_sites'][0]['landing_pad'] = '0x84'
    reject('skip-second-member-on-unwind', lambda: semantics(bad))
    # All local evidence files are sealed; manifest deliberately excludes itself.
    listed = set()
    for line in (PACKET / 'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
        digest, name = line.split('  ', 1)
        require(hashlib.sha256((PACKET / name).read_bytes()).hexdigest() == digest, 'manifest ' + name)
        listed.add(name)
    require(listed == {p.name for p in PACKET.iterdir() if p.is_file() and p.name != 'MANIFEST.sha256'}, 'complete manifest')
    print(json.dumps({'result': 'PASS', 'target_sha256': SHA,
          'full_fdes_inspected': 4, 'new_registered_bytes': 0,
          'live_registry_overlaps': ownership(), 'rejected_controls': rejected}, indent=2))

if __name__ == '__main__':
    main()
