"""RE-001 #3929. Resolve two copied-u8 paths and reject a third text match."""
from collections import Counter
from pathlib import Path
import json
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-001-node115-l1-tracker-bytes'))
import tracker as tr
from tracker import (ROOT, own, sha, check, symbols, extract, compare, dest, data,
                     refs, section, resolve, imported, GOT, uw, read, record)

WORK = ROOT/'work/l1-history-asset'
HISTORY, ASSET, CONTROL = 0x1872fd0, 0x4814520, 0x47d4cd0
CASES = {
    HISTORY: ('exchange', 'SettledOutcomeHistory', 5, 0x18d5760),
    ASSET: ('assets', 'PerpAssetInfo', 4, 0x49097c0),
}
GOT_BINDINGS = {**GOT, 0x64dfed0: ('Unexpected', 0x5c4f380)}


def save(name, buf):
    if sys.argv[1:] == ['--write']:
        (HERE/name).write_bytes(buf)
    check(buf == (HERE/name).read_bytes(), name)
    print(name, sha(buf))


def helper(o, y, defs):
    u, z = resolve(o, y, defs)
    if z['st_info']['type'] == 'STT_SECTION':
        z, = [e for e in symbols(u).iter_symbols() if e['st_shndx'] == z['st_shndx']
              and e['st_info']['type'] == 'STT_FUNC' and e['st_size']]
    return u, z


# Different fields can call indistinguishable unlinked visit_u8 bodies.
EXPECTED = {
    0x2b64720: 'a sequenced map', 0x2b64600: 'a sequenced map', 0x2b64cc0: 'a sequenced map',
    0x264cc00: 'a sequence', 0x264a7d0: 'a sequence',
    0x5aecff0: 'tuple struct MarginTableId', 0x5a27960: 'enum MarginMode',
}


def formatter(o, s, va, defs, text):
    result = record(va, o, s)
    (r, literal), = refs(o, section(o, s))
    check(r['r_offset'] == 14 and r['r_info_type'] == 2 and r['r_addend'] == -4, 'fmt reference')
    ptr = dest(read(va, 25), va, 14)
    n = int.from_bytes(read(va+19, 4), 'little')
    check(data(*resolve(o, literal, defs)) == read(ptr,n) == text.encode(), text)
    result.update(description=text, literal=hex(ptr))
    return result


def expected(u, k, va, defs):
    r, y = refs(u, section(u,k))[0]
    check(r['r_info_type'] == 2 and r['r_addend'] == -4, 'table reference')
    table = dest(read(va,k['st_size']), va, r['r_offset'])
    g, j = resolve(u, y, defs)
    (slot, method), = refs(g, section(g,j))
    check(data(g,j) == read(table,32) and slot['r_offset'] == 24 and slot['r_info_type'] == 1
          and not slot['r_addend'] and '8Expected3fmt' in method.name, 'expected slot')
    target = tr.im.relative[table+24]
    return dict(table=hex(table), method=formatter(*helper(g, method, defs), target, defs, EXPECTED[va]))


def swapped_fields(a, b, t, rel, helpers):
    x, y = 0x5aecff0, 0x5a27960
    check(helpers[hex(x)]['source_hex'] == helpers[hex(y)]['source_hex'], 'identical code')
    bad = bytearray(t)
    for i, v in [(380, y), (438, x)]:
        bad[i:i+4] = (v-a-i-4).to_bytes(4, 'little', signed=True)
    def fields(buf):
        return [helpers[hex(dest(buf,a,i))]['expected']['method']['description'] for i in (380,438)]
    check(compare(b,bad,rel)['relocation_qualified'] and fields(t) == [EXPECTED[x],EXPECTED[y]]
          and fields(bad) == fields(t)[::-1], 'swapped fields')


def bind(o, y, v, kind, symbol, defs, helpers):
    if v == 0x64df508:
        check(kind == 9 and symbol == 'memcpy', symbol)
        imported(v, 6, symbol)
        return dict(import_name=symbol)
    if v == 0x63f0a50:
        check(kind == 4 and symbol == '_Unwind_Resume' and read(v, 2) == b'\xff\x25'
              and dest(read(v, 6), v, 2) == 0x64ee178, symbol)
        imported(0x64ee178, 7, symbol)
        return dict(plt=symbol)
    if kind == 9:
        label, fn = GOT_BINDINGS[v]
        check(label in symbol and tr.im.relative[v] == fn, symbol)
        return dict(function=hex(fn), end=hex(tr.ends[fn]))
    if v == 0x57a6f70:
        u, z = helper(o, y, defs)
        code = section(u, z).data()
        check(z['st_size'] == len(code) == tr.ends[v]-v == 16 and not z['st_value']
              and z['st_info']['type'] == 'STT_FUNC' and code == read(v, 16)
              and '8Expected' in z.name, symbol)
        return dict(function=hex(v), end=hex(tr.ends[v]), raw_equal=code.hex())
    if kind == 4:
        u, z = helper(o, y, defs)
        helpers[hex(v)] = record(v, u, z)
        if v in EXPECTED:
            helpers[hex(v)]['expected'] = expected(u, z, v, defs)
        return dict(function=hex(v), end=hex(tr.ends[v]))
    check(kind == 2, kind)
    if v == 0x44f07a:
        raw = data(*resolve(o, y, defs))
        check(len(raw) == 30 and raw == read(v, 30) and b'invalid type' in raw, symbol)
        return dict(literal_hex=raw.hex())
    if v == 0x649b678:
        u, z = resolve(o, y, defs)
        raw = data(u, z)
        (r, method), = refs(u, section(u, z))
        check(raw == read(v, 32) and r['r_offset'] == 24 and r['r_info_type'] == 1
              and not r['r_addend'] and '8PerpCoin' in method.name and
              tr.im.relative[v+24] == 0x4d9c7e0, 'PerpCoin vtable')
        helpers['0x4d9c7e0'] = formatter(*helper(u, method, defs), 0x4d9c7e0, defs, 'tuple struct PerpCoin')
        return dict(slot=hex(v+24), pointer='0x4d9c7e0', method=method.name, source=raw.hex())
    return tr.datum(o, y, v, defs)


def run(folder):
    (o, _, path), _, defs = tr.find(folder)
    frames = uw.Object(path.read_bytes())
    rows = {}
    for a, name in [(HISTORY, 'SettledOutcomeHistory'), (ASSET, 'PerpAssetInfo'),
                    (CONTROL, 'VaultUserState')]:
        s, = [s for s in symbols(o).iter_symbols() if s['st_size'] and name+'Nt' in s.name and '11Deserialize11deserializeNt' in s.name
              and all(k in s.name for k in ('9visit_seq', '15SeqDeserializer', '6Copied'))]
        row = record(a, o, s)
        t, b = (bytes.fromhex(row[k+'_hex']) for k in ('target', 'source'))
        rel = row['relocations']
        if a == CONTROL:
            (_, y), = [(r, y) for r, y in refs(o, section(o, s)) if r['r_offset'] == 40]
            u, z = resolve(o, y, defs)
            (_, lit), = refs(u, section(u, z))
            src = data(*resolve(u, lit, defs))
            v = dest(t, a, 40)
            tgt = read(tr.im.relative[v], int.from_bytes(read(v+8, 8), 'little'))
            check(v == 0x64979b8 and src == b'struct VaultUserState with 4 elements'
                  and tgt == b'struct UserState with 4 elements', (src, tgt))
            row.update(rejected=True, source_description=src.decode(), target_description=tgt.decode())
            rows['control'] = row
            continue
        component, _, count, _ = CASES[a]
        tr.LITERAL = f'struct {name} with {count} elements'.encode()
        obj = frames.frame(s['st_shndx'], 0)
        target = target_frames.frame(a)
        check(not uw.differences(obj, target) and obj['sites'] == target['sites'], 'unwind')
        frame = {k:v.hex() if isinstance(v, bytes) else v for k,v in target.items()}
        details, sites, bindings, helpers = {}, {}, {}, {}
        for x, (_, y) in zip(rel, refs(o, section(o, s)), strict=True):
            i, k = x['offset'], x['symbol']
            v = dest(t, a, i)
            check(x['width'] == 4 and x['addend'] == -4 and b[i:i+4] == bytes(4)
                  and bindings.setdefault(k, v) == v, k)
            bad = bytearray(t)
            bad[i] ^= 1
            check(dest(bad, a, i) != v and compare(b, bad, rel)['relocation_qualified'], i)
            sites.setdefault(hex(v), []).append(i)
            if hex(v) not in details:
                details[hex(v)] = bind(o, y, v, x['type'], k, defs, helpers)
        check(len(details) == len(bindings) and
              sum('context' in x for x in details.values()) == 1, 'binding')
        for i in (0, len(t)//2, len(t)-5):
            bad = bytearray(t)
            bad[i] ^= 1
            check(compare(b, bad, rel)['non_relocation_difference_offsets'] == [i], i)
        if a == ASSET:
            swapped_fields(a, b, t, rel, helpers)
        row.update(source_offset=0, sites=sites, destinations=details, unwind=frame)
        rows[component] = dict(sha256=own.SHA, records=[row], helpers=helpers)
    return rows


if __name__ == '__main__':
    tr.im = own.Image(own.TARGET.read_bytes())
    check(sha(tr.im.data) == own.SHA, 'target')
    tr.ends = dict(own.load_fdes(tr.im.data))
    target_frames = uw.load_target()
    one, two = [(ROOT/(WORK/(name+'.path')).read_text().strip()).resolve()
                for name in ('first', 'second')]
    rows = run(one/'release/deps')
    check(one != two and rows == run(two/'release/deps'), 'builds')
    print(own.SHA, 'two builds agree')
    print('swapped asset calls pass mask, reverse expected MarginTableId and MarginMode')
    for c, doc in rows.items():
        if c == 'control':
            print(hex(CONTROL), 'text match rejected', doc['source_description'], doc['target_description'])
            save('control.json', (json.dumps(dict(sha256=own.SHA, result=doc), indent=2, sort_keys=True)+'\n').encode())
            continue
        r, = doc['records']
        print(c, hex(r['start']), hex(r['end']), r['bytes'], r['raw_equal_bytes'],
              r['equal_non_relocation_bytes'], Counter(x['type'] for x in r['relocations']),
              'LSDA', len(r['unwind']['sites']), 'helpers', len(doc['helpers']))
        print('all operand bit flips pass mask and change destination, three body flips rejected')
        save(c+'/comparison.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())
        save(c+'/bodies.bin', bytes.fromhex(r['source_hex']))
