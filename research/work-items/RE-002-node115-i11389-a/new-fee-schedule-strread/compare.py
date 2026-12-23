"""Replay retained compiler objects against complete #115 FDEs, offline."""
import csv
import hashlib
import json
import struct
from pathlib import Path

import capstone as cs

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROOT = Path('research/work-items')
OLD = ROOT / 'RE-002-i3929-harness-same-extent-wave2'
FEES = ROOT / 'RE-005-i3912-vote-fee-json'
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def source(packet, va, size):
    census = json.loads((packet / 'census.json').read_bytes())
    assert census['target_sha256'] == SHA
    r, = [x for x in census['records'] if x['start'] == va]
    assert r['end'] == va + size
    off = r['source_offset']
    data = (packet / 'bodies.bin').read_bytes()[off:off + size]
    assert digest(data) == r['source_body_sha256']
    print(packet, off, digest(data), r.get('symbol', r.get('source_symbol')))
    return r, data


def compare(target, obj, fields):
    assert len(target) == len(obj)
    mask = {n for f in fields for n in range(f['offset'], f['offset'] + f['width'])}
    raw = [i for i, (a, b) in enumerate(zip(target, obj)) if a != b]
    fixed = sorted(set(raw) - mask)
    print('raw equal', len(obj)-len(raw), '/', len(obj), 'fixed equal',
          len(obj)-len(mask)-len(fixed), '/', len(obj)-len(mask))
    print('raw differences', raw, 'fixed differences', fixed)
    return fixed


def replay(va, size, caller, packet, sibling, destinations, prior_bad):
    assert __debug__
    elf = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(elf) == SHA
    print('RE-002 #11389 node115', SHA)
    with open('work/index/node-115-fde.tsv') as f:
        frames = {int(r['start_va'], 16): r for r in csv.DictReader(f, delimiter='\t')}
    windows = {r['start']: r for r in json.loads(
        Path('research/catalogue/byte-coverage.json').read_bytes())['windows']}

    def body(start):
        r = frames[start]
        end = int(r['end_va'], 16)
        print(r)
        data = elf[start-4096:end-4096]
        if start in windows:
            w = windows[start]
            assert end == w['end'] and digest(data) == w['target_body_sha256']
            print(w['id'], w['relocation_qualified'], digest(data))
        return data

    target = body(va)
    peer = body(sibling)
    assert len(target) == len(peer) == size
    parent = max(i for i in frames if i <= caller)
    sites = [i for i in md.disasm(body(parent), parent) if i.address == caller]
    call, = sites
    assert call.mnemonic == 'call' and call.operands[0].imm == va
    print('caller', hex(caller), call.bytes.hex(), hex(va))
    old, neg = source(OLD, va, size)
    assert len(compare(target, neg, old['relocations'])) == prior_bad
    record, obj = source(packet, sibling, size)
    fields = record['relocations']
    assert not compare(target, obj, fields)
    assert not compare(peer, obj, fields)
    print('compiler bytes', obj.hex())
    insns = list(md.disasm(target, va))
    assert sum(i.size for i in insns) == size
    for i in insns:
        print(hex(i.address), i.bytes.hex(), f'{i.mnemonic} {i.op_str}'.rstrip())
    assert len(fields) == len(destinations)
    for field, expected in zip(fields, destinations):
        off = field['offset']
        assert field['width'] == 4 and field['addend'] == -4
        i, = [i for i in insns if i.address + i.size == va + off + 4]
        if field['kind'] == 4:
            assert i.mnemonic == 'call' and i.imm_size == 4
        else:
            assert field['kind'] == 9 and i.disp_size == 4 and 'rip' in i.op_str
        def decode(data, base):
            return base + off + 4 + struct.unpack_from('<i', data, off)[0]
        pair = decode(target, va), decode(peer, sibling)
        print(field, *map(hex, pair))
        assert pair == expected
        for dest in set(pair):
            if dest in windows:
                body(dest)
                assert windows[dest]['relocation_qualified']
        bad = bytearray(target)
        bad[off] ^= 1
        assert decode(bad, va) != expected[0]
    bad = bytearray(target)
    bad[0] ^= 1
    assert compare(bad, obj, fields) == [0]
    print('rejected entry mutation and', len(fields), 'individual destination flips')


if __name__ == '__main__':
    replay(0x1d73fc0, 315, 0x28d12e1, FEES, 0x5258d10, [
        (0x1e41c80, 0x5268f00), (0x64df508,)*2, (0x1d75420, 0x5259050),
        (0x1daf420, 0x525c120), (0x64df4a0,)*2, (0x1daf420, 0x525c120),
        (0x64df4c0,)*2, (0x64df4a0,)*2, (0x63f0a50,)*2], 72)
