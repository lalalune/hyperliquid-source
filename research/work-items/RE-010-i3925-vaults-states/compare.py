"""RE-010 #3925. Place three Vault user_states writers from disjoint code."""
import argparse
import json
import struct
import sys
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
PARENT = HERE.parent / 'RE-010-i3925-vaults-vec-time'
sys.path.insert(0, str(PARENT))
from compare import extract, reg, v

PACKET = str(HERE.relative_to(v.ROOT))
PARENTS = (0x28b9990, 0x44a6a20, 0x4d7e5d0)
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def predict(data):
    # No operand from a user_states writer enters the placement calculation.
    fdes = {r['start']: r['end']-r['start'] for r in v.fde_extents(data)[1] if r['section'] == '.text'}

    def insns(a):
        return list(CS.disasm(v.va_bytes(data, a, fdes[a]), a))

    def calls(a):
        return [int(i.op_str, 16) for i in insns(a) if i.mnemonic == 'call' and i.op_str.startswith('0x')]

    def repeated(a, count):
        edges = calls(a)
        return [x for x in sorted(set(edges)) if edges.count(x) == count]

    windows = json.loads((v.ROOT/'research/catalogue/byte-coverage.json').read_bytes())['windows']
    candidates = [w for w in windows if w['id'].startswith('node115-w20-rmp-serde-')
                  and 'collect_seq' in w['label'] and w['bytes'] == 831]
    by_reserve = {}
    rejected = []
    for w in candidates:
        a = w['start']
        assert fdes[a] == 831 and w['relocation_qualified']
        assert v.sha(v.va_bytes(data, a, 831)) == w['target_body_sha256']
        leas = [i.op_str for i in insns(a) if i.mnemonic == 'lea']
        if 'rcx, [rax + 0x48]' not in leas or 'rdx, [rax + 0x18]' not in leas:
            continue
        pair, = repeated(a, 2)
        matches = []
        for dst in calls(pair):
            if dst not in fdes:
                continue
            keys = [i.op_str.split(', ')[-1] for i in insns(dst)
                    if i.mnemonic == 'mov' and i.op_str.startswith('byte ptr [')]
            if all(hex(k) in keys for k in b'ofb'):
                matches.append(dst)
        if not matches:
            rejected.append(hex(a))
            continue
        state, = matches
        reserve, = repeated(state, 11)
        assert reserve in calls(pair) and reserve not in by_reserve
        by_reserve[reserve] = (a, pair, state)
    assert len(by_reserve) == len(rejected) == 3
    rows = []
    for parent in PARENTS:
        reserve, = repeated(parent, 7)
        collect, pair, state = by_reserve.pop(reserve)
        # The parent passes +0x50 for this field. Its direct call supplies the placement VA.
        site, = [i for i in insns(parent) if i.mnemonic == 'call' and i.op_str.startswith('0x')
                 and fdes.get(int(i.op_str, 16)) == 415]
        rows.append(dict(parent=parent, call=site.address, start=int(site.op_str, 16),
                         reserve=reserve, collect=collect, pair=pair, state=state))
    return rows, rejected


def relocate(body, slots, row):
    placed = bytearray(body)
    for r in slots:
        assert r['kind'] == 4 and r['addend'] == -4 and r['width'] == 4
        off = r['offset']
        assert body[off-1] == 0xe8 and body[off:off+4] == bytes(4)
        if 'collect_seq' in r['symbol']:
            dest = row['collect']
        else:
            assert 'do_reserve_and_handle' in r['symbol']
            dest = row['reserve']
        struct.pack_into('<i', placed, off, dest + r['addend'] - row['start'] - off)
    return bytes(placed)


def rebuild(out):
    _, parent, rels, funcs = extract(out)
    assert v.sha(parent) == v.sha((PARENT/'bodies.bin').read_bytes())
    slot, = [r for r in rels if r['offset'] == 0x219]
    body, slots = funcs[slot['symbol'].removeprefix('.text.')]
    assert len(body) == 415 and len(slots) == 3
    return body, slots


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('out', nargs='+', type=Path)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    data = v.load_target()
    rows, rejected = predict(data)
    body, slots = rebuild(args.out[0])
    for path in args.out[1:]:
        assert rebuild(path) == (body, slots)
    placed = [relocate(body, slots, row) for row in rows]
    assert v.masked_hits(data, body, slots) == [r['start'] for r in rows]
    print(v.TARGET_SHA256, 'builds', len(args.out), 'object', v.sha(body))
    print('other 72-byte stride / +24 candidates rejected', rejected)
    records = []
    for idx, (row, code) in enumerate(zip(rows, placed)):
        a = row['start']
        stats, dests, _, neg = v.check(data, a, body, slots)
        target = v.va_bytes(data, a, len(body))
        assert code == target and v.masked_hits(data, code, []) == [a]
        assert neg == dict(bit_flips_rejected=403, bit_flip_sites=403, reloc_shifts_rejected=3,
                           truncation_rejected=1)
        other = rows[(idx+1) % len(rows)]
        for key in ('reserve', 'collect'):
            assert relocate(body, slots, {**row, key: other[key]}) != target
        print({k: hex(x) for k,x in row.items()}, stats['raw_equal_bytes'], '-> 415/415', v.sha(code))
        records.append(dict(id=f'node115-i3925-vaults-user-states-{a:x}', start=a, end=a+415,
                            start_va=hex(a), size=415, body_offset=idx*415, source_offset=idx*415,
                            body_sha256=v.sha(code), source_body_sha256=v.sha(code), target_body_sha256=v.sha(target),
                            relocations=[], object_relocations=slots, before=stats, after=v.bp.compare(code,target,[]),
                            destinations=dests, witnesses=row, negative_controls=neg))
    doc = dict(packet=PACKET, target_sha256=v.TARGET_SHA256, records=records, rejected=rejected)
    files = {'object.bin': body, 'bodies.bin': b''.join(placed),
             'records.json': (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()}
    for file, content in files.items():
        if args.write:
            (HERE/file).write_bytes(content)
        assert (HERE/file).read_bytes() == content
    if args.register:
        reg.PACKET = PACKET
        wins = [reg.window(r,i) for i,r in enumerate(records)]
        for w in wins:
            w['label'] = 'Vault Vec user_states field with resolved calls ' + hex(w['start'])
            w['boundary_basis'] = 'Complete node #115 .text FDE, rustc 1.95.0 ThinLTO, three PLT32 placements from disjoint call paths, unique raw hit'
            del w['relocations']
        for old in reg.vreg.load()['windows']:
            for w in wins:
                if old['target'] == 'node115' and old['id'] != w['id']:
                    assert old['end'] <= w['start'] or w['end'] <= old['start'], old['id']
        pins = {PACKET+'/'+f: v.sha(files[f]) for f in ('records.json','bodies.bin')}
        print('replaced, added',reg.vreg.upsert_windows(wins, evidence=pins))


if __name__ == '__main__':
    main()
