"""RE-005 #3912. MessagePack QQ payload and its final optional bool field."""
import argparse
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
BASE = ROOT/'research/work-items'
sys.path.insert(0, str(BASE/'RE-005-i3912-settlement-iterator'))
from census import R, frame, operands
from byte_progress import require, digest, compare
from vaults_registry_i3925 import load, upsert_windows

BORROW, OWN = 0x53a91d0, 0x53a96c0
FLAG = {BORROW: (759, 0x54333a0), OWN: (803, 0x54346e0)}
PARENTS = {BORROW: (0x53b2db0, 0x53b4c93, 0x5301830, 0x5301888),
           OWN: (0x53b52a0, 0x53b7183, 0x5304660, 0x53046aa)}
KEYS = dict(zip('dDrwebmaA', [0x9247d0, 0x9249ed, 0x92469b, 0x92468e, 0x92469a,
                                0x92466b, 0x9247d1, 0x924679, 0x9249f1], strict=True))
GROW, RESERVE = 0x5963650, 0x5963a10
STR, VEC = 0x57cf860, 0x57cf5d0
CALLS = {
    BORROW: [0x57ce100, 0x57ceba0] + [STR]*7 + [0x52f0080, STR, STR, 0x52f0080,
             0x52f0560, 0x5434820, 0x5434370, 0x54333a0, 0x5434820] + [GROW, RESERVE]*3,
    OWN: [VEC]*4 + [0x52f0170, VEC, VEC, 0x52f0170, 0x52f0660, 0x54344c0,
          0x5434610, 0x54346e0, 0x54344c0] + [RESERVE]*10,
    0x54333a0: [STR, 0x52f0560, GROW, RESERVE],
    0x54346e0: [RESERVE, 0x57d0b20, RESERVE, RESERVE, RESERVE],
}
LABELS = {BORROW: 'dDrwebmA', OWN: 'webmA', 0x54333a0: 'a', 0x54346e0: ''}
# Independent comparison windows in RE-002-node115-rmp-encode-link.
RMP = {0x57ce100: (26564, 'write_map_len'), 0x57ceba0: (27299, 'write_array_len'),
       VEC: (29872, 'write_str'), STR: (30522, 'write_str')}


def extract(folder):
    return {n: (p, b, r) for p in sorted(folder.glob('*.o')) if p.read_bytes()[:4] == b'\x7fELF'
            for n, b, r in R.read_object(p)[0]}


def incoming(im, a, fs, name):
    root, lea, wrapper, site = PARENTS[a]
    table = 0x922cb4 if a == BORROW else 0x922e7c
    slot = table + 4 * 87
    require(table + struct.unpack('<i', im.at(slot, 4))[0] == lea-4
            and im.at(lea-4, 4) == bytes.fromhex('4983c608'), 'QQ table arm')
    for pc, label in [(lea, b'VoteGlobalAction'), (lea+7, b'QQ')]:
        require(im.at(im.operand(pc, 3), len(label)) == label, 'vote label')
    require(im.at(lea+28, 6) == bytes.fromhex('41b857000000'), 'variant 87')
    for start, pc, dest in [(root, lea+38, wrapper), (wrapper, site, a)]:
        require(start < pc < im.ends[start] and im.at(pc, 1) == b'\xe8'
                and im.operand(pc, 1) == dest, 'inbound call')
    (caller, b, r), = [(n, b, r) for n, (_, b, r) in fs.items() if 'serialize_newtype_variant' in n
                       and any(ref == ('symbol', name) for _, ref in r)]
    result = compare(b, im.body(wrapper), [m for m, _ in r]) if len(b) == len(im.body(wrapper)) else None
    return dict(root=root, table=table, index=87, call=lea+38, wrapper=wrapper, payload_call=site,
                compiled_symbol=R.short(caller), compiled_size=len(b),
                captured_size=len(im.body(wrapper)), comparison=result)


def check(im, a, name, fs, seen, linked):
    path, code, refs = fs[name]
    raw = im.body(a)
    masks = [m for m, _ in refs]
    with path.open('rb') as f:
        require([m for m, _ in operands(ELFFile(f), name)] == masks, 'whole function')
    result = compare(code, raw, masks)
    require(len(code) == im.ends[a]-a and result['relocation_qualified'], 'extent or opcode')
    calls, keys = iter(CALLS[a]), iter(LABELS[a])
    edges = []
    for m, (kind, val) in refs:
        off = m['offset']
        require(m == dict(offset=off, width=4, kind=2 if kind == 'bytes' else 4, addend=-4)
                and code[off:off+4] == bytes(4), 'relocation')
        if kind == 'bytes':
            key = next(keys)
            dest = KEYS[key]
            require(bytes.fromhex(val) == im.at(dest, 1) == key.encode(), 'key')
            edge = dict(literal=key)
        else:
            dest = next(calls)
            require(kind == 'symbol' and code[off-1] == (0xe9 if (a, off) == (0x54333a0, 139) else 0xe8)
                    and seen.setdefault(dest, val) == val, (hex(a), off, hex(dest), code[off-1], val,seen.get(dest)))
            helper = fs[val]
            other = im.body(dest)
            edge = dict(symbol=R.short(val), source_size=len(helper[1]), target_size=len(other),
                        source_sha256=digest(helper[1]), target_sha256=digest(other))
            if dest in RMP:
                pos, role = RMP[dest]
                require(role in val and len(helper[1]) != len(other)
                        and linked[pos:pos+len(other)] == other, 'separate RMP witness')
                edge['linked_offset'] = pos
            else:
                stats = compare(helper[1], other, [f for f, _ in helper[2]])
                require(stats['relocation_qualified'], 'helper '+hex(dest))
                edge['same_build_fixed'] = stats['non_relocation_bytes']
        require(im.operand(a, off) == dest, 'destination')
        edges.append(dict(offset=off, destination=dest, **edge))
    require(not list(calls) and not list(keys), 'missing fields')
    return dict(start=a, end=im.ends[a], symbol=R.short(name), relocations=masks, edges=edges,
                source_body_sha256=digest(code), target_body_sha256=digest(raw), comparison=result)


def measure(folder, im):
    fs = extract(folder/'20')
    linked = (BASE/'RE-002-node115-rmp-encode-link/linked-code.bin').read_bytes()
    rows, blob, jobs, seen = [], b'', [], {}
    for addr in (BORROW, OWN):
        name, = [n for n, (_, b, _) in fs.items() if 'TokenChange$GT$9serialize' in n
                 and len(b) == len(im.body(addr))]
        off, flag = FLAG[addr]
        child, = [v for m, (k, v) in fs[name][2] if k == 'symbol' and m['offset'] == off]
        require('SerializeStruct$GT$15serialize_field' in child, 'a helper')
        for a, n in [(addr, name), (flag, child)]:
            row = check(im, a, n, fs, seen, linked)
            if a == addr:
                row['incoming'] = incoming(im, addr, fs, n)
            row['source_offset'] = len(blob)
            rows.append(row)
            blob += fs[n][1]
            jobs.append((fs[n][0], n, a))
    control = sorted((len(b), digest(b)) for n, (_, b, _) in extract(folder/'16').items()
                     if 'TokenChange$GT$9serialize' in n)
    require([n for n, _ in control] == [1126, 1226], 'control sizes')
    return dict(target_sha256=R.SHA, records=rows, control=control), blob, jobs


def mutations(raw, code, row):
    def accepts(b):
        return len(b) == len(code) and compare(code, b, row['relocations'])['relocation_qualified'] and all(
            row['start']+e['offset']+4+struct.unpack_from('<i', b, e['offset'])[0] == e['destination']
            for e in row['edges'])
    require(accepts(raw) and not accepts(raw[:-1]) and not accepts(raw+b'\0'), 'bounds')
    for i in range(len(raw)):
        b = bytearray(raw)
        b[i] ^= 1
        require(not accepts(b), 'mutation')


def main():
    p = argparse.ArgumentParser()
    p.add_argument('build', type=Path, nargs=2)
    group = p.add_mutually_exclusive_group()
    group.add_argument('--record', action='store_true')
    group.add_argument('--register', action='store_true')
    args = p.parse_args()
    first, repeat = args.build
    require(__debug__ and first.resolve() != repeat.resolve(), 'builds')
    im = R.Image(R.NODE.read_bytes())
    print('Linux x86-64 node #115', R.SHA)
    doc, blob, jobs = measure(first, im)
    require(measure(repeat, im)[:2] == (doc, blob), 'repeat')
    print('Two 20-unit builds agree. 16-unit controls', doc['control'])
    for row, (obj, name, addr) in zip(doc['records'], jobs, strict=True):
        c = row['comparison']
        print(hex(addr), hex(row['end']), c['raw_equal_bytes'], 'raw', c['non_relocation_bytes'],
              'fixed', len(row['edges']), 'fields')
        for e in row['edges']:
            print(e['offset'], hex(e['destination']), e.get('literal') or e.get('symbol'),
                  e.get('source_size', ''), e.get('target_size', ''), end='')
            print(' separate' if 'linked_offset' in e else ' same build' if 'symbol' in e else ' key')
        frame.unwind(im, obj, name, addr)
        offset = row['source_offset']
        raw = im.body(addr)
        mutations(raw, blob[offset:offset+len(raw)], row)
    print('Rejected both extent changes per body and all', len(blob), 'XOR-1 mutations.')
    body, proof = HERE/'bodies.bin', HERE/'census.json'
    for path, data in [(body, blob), (proof, (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.record:
            path.write_bytes(data)
        require(path.read_bytes() == data, path.name)
        print(path.name, digest(data))
    if args.record:
        return
    pins = {str(f.relative_to(ROOT)): digest(f.read_bytes()) for f in (body, proof)}
    evidence = str(proof.relative_to(ROOT))
    windows = []
    registry = load()
    for i, row in enumerate(doc['records']):
        a, b = row['start'], row['end']
        w = dict(id=f'node115-aw-qq-token-change-{a:x}', component='action-wire', target='node115',
                 start=a, end=b, label='VoteGlobalAction QQ TokenChange MessagePack',
                 target_body_sha256=row['target_body_sha256'],
                 source_kind='Rust 1.95.0 ThinLTO, rmp-serde 1.3.0 and rmp 0.8.14',
                 boundary_basis='Complete FDE and STT_FUNC, CFI and LSDA check',
                 evidence=evidence, source=dict(path=str(body.relative_to(ROOT)), encoding='binary',
                 offset=row['source_offset'], body_sha256=row['source_body_sha256']),
                 relocations=dict(path=evidence, pointer=['records', i, 'relocations']))
        if a not in PARENTS:
            w.update(dependency='vendored-crates', label='TokenChange a field rmp-serde SerializeStruct')
        hits = [r for r in registry['windows'] if r['target'] == 'node115' and r['start'] < b and r['end'] > a]
        require(hits == [w] or (args.register and not hits), 'occupied')
        windows.append(w)
    if args.register:
        upsert_windows(windows, shard='research/byte-windows/fp-action-wire.json', evidence=pins)
    else:
        require(pins.items() <= registry['evidence_sha256'].items(), 'pins')


if __name__ == '__main__':
    main()
