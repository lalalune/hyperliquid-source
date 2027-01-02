#!/usr/bin/env python3
"""Relocation-qualified byte match of the rebuilt Route release drops with #115 0x5b0a510, 0x5b0d4b0, 0x5b27940.

--generate DEPS  read the rebuilt objects (harness/ build from compare.py --build), write route-rebuilt.bin
                 (Route<4> drop at offset 0, Route<8> drop at offset 153) and match.json.
--object DEPS    check that a fresh build's objects equal route-rebuilt.bin and the match.json relocations.
--verify         recheck match.json and route-rebuilt.bin against the target without any build.

Relocation destinations are resolved without reading displacement bytes of the target windows:
direct calls by registered window id, GOT slots through .rela.dyn RELATIVE entries to registered
windows, _Unwind_Resume through .rela.plt and its .plt stub. The placed body must equal the target
bytes. Static analysis only. MIT.
"""
import argparse, glob, hashlib, json, os, struct, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
sys.path.insert(0, os.path.join(ROOT, 'tools'))
from byte_progress import load_registry  # noqa: E402
from elf_index import sections, unwind_index  # noqa: E402

def _strict_object_pairs_265_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(ROOT, 'artifacts/node/115/hl-node')
BIN = os.path.join(HERE, 'route-rebuilt.bin')
OUT = os.path.join(HERE, 'match.json')
SIZE = 153
MODELS = [(4, 'Route$LT$4_usize$GT$', 0), (8, 'Route$LT$8_usize$GT$', SIZE)]
TREE = {4: 'node115-rust-vendor-w5-rust-alloc-5246b60', 8: 'node115-rsc-524a160'}
TARGETS = [(0x5B0A510, 4), (0x5B0D4B0, 8), (0x5B27940, 8)]
LINER = 'node115-fp-rejection-task-5b1f1c0'
GOT = {
    '_rjem_sdallocx': 'node115-native-w3-tls-0320',
    '_ZN5alloc4sync16Arc$LT$T$C$A$GT$9drop_slow': 'node115-sysroot-storage-native-1697b60',
    '_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup': 'node115-std-1680cab',
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def object_bodies(deps):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    found = dict()
    for path in sorted(glob.glob(os.path.join(deps, 'rt-*.rcgu.o'))):
        with open(path, 'rb') as f:
            if f.read(4) != b'\x7fELF':
                continue
            f.seek(0)
            elf = ELFFile(f)
            symtab = elf.get_section_by_name('.symtab')
            for i, sec in enumerate(elf.iter_sections()):
                for n, key, _off in MODELS:
                    if not (sec.name.startswith('.text._ZN4core3ptr') and 'routes..' + key in sec.name):
                        continue
                    rels = []
                    for rs in elf.iter_sections():
                        if isinstance(rs, RelocationSection) and rs['sh_info'] == i:
                            for r in rs.iter_relocations():
                                sym = symtab.get_symbol(r['r_info_sym'])
                                name = sym.name or elf.get_section(sym['st_shndx']).name
                                rels.append({'offset': r['r_offset'], 'type': r['r_info_type'],
                                             'addend': r['r_addend'], 'symbol': name})
                    found.setdefault(n, []).append((sec.name, sec.data(), sorted(rels, key=lambda r: r['offset'])))
    for n, key, _off in MODELS:
        if len(found.get(n, [])) != 1:
            raise SystemExit('%s sections found: %d' % (key, len(found.get(n, []))))
    return {n: found[n][0] for n in found}


def target_maps(data):
    secs = {s['name']: s for s in sections(data)}
    got = dict()
    rd = secs['.rela.dyn']
    for pos in range(rd['offset'], rd['offset'] + rd['size'], 24):
        o, info, add = struct.unpack_from('<QQq', data, pos)
        if info & 0xFFFFFFFF == 8:
            got.setdefault(add, []).append(o)
    ds, st = secs['.dynsym'], secs['.dynstr']
    plt = dict()
    rp = secs['.rela.plt']
    for pos in range(rp['offset'], rp['offset'] + rp['size'], 24):
        o, info, add = struct.unpack_from('<QQq', data, pos)
        k = struct.unpack_from('<I', data, ds['offset'] + (info >> 32) * 24)[0]
        plt[data[st['offset'] + k:].split(b'\0', 1)[0].decode()] = o
    p = secs['.plt']
    stubs = dict()
    for a in range(p['address'], p['address'] + p['size'], 16):
        off = p['offset'] + a - p['address']
        if data[off:off + 2] == b'\xff\x25':
            stubs[a + 6 + struct.unpack_from('<i', data, off + 2)[0]] = a
    return got, plt, stubs


def fde_extent(data, start):
    secs, entries = unwind_index(data)
    row = next(e for e in entries if e['start'] == start)
    eh = next(s for s in secs if s['name'] == '.eh_frame')
    off = eh['offset'] + row['fde'] - eh['address']
    begin = row['fde'] + 8 + struct.unpack_from('<i', data, off + 8)[0]
    size = struct.unpack_from('<I', data, off + 12)[0]
    return begin, begin + size


def resolve(data, rels, n):
    windows = {w['id']: w for w in load_registry(ROOT)['windows'] if w.get('target') == 'node115'}
    got, plt, stubs = target_maps(data)
    out = []
    for r in rels:
        sym = r['symbol']
        if r['type'] == 4 and sym == '_Unwind_Resume':
            dest, how = stubs[plt[sym]], '.rela.plt JUMP_SLOT %s, .plt stub' % hex(plt[sym])
        elif r['type'] == 4 and 'BTreeMap' in sym and 'Drop' in sym:
            dest, how = windows[TREE[n]]['start'], 'registered window ' + TREE[n]
        elif r['type'] == 4 and 'DailyLiner' in sym:
            dest, how = windows[LINER]['start'], 'registered window ' + LINER
        elif r['type'] == 9:
            wid = next(v for k, v in GOT.items() if sym.startswith(k))
            slots = got.get(windows[wid]['start'], [])
            if len(slots) != 1:
                raise SystemExit('GOT slots for %s: %d' % (sym, len(slots)))
            dest, how = slots[0], '.rela.dyn RELATIVE to registered window ' + wid
        else:
            raise SystemExit('unexpected relocation %r' % r)
        out.append(dict(r, destination=dest, resolution=how))
    return out


def place(body, rels, start):
    b = bytearray(body)
    for r in rels:
        struct.pack_into('<i', b, r['offset'], r['destination'] + r['addend'] - (start + r['offset']))
    return bytes(b)


def check(body, rels, data, start, n):
    text = next(s for s in sections(data) if s['name'] == '.text')
    tgt = data[text['offset'] + start - text['address']:text['offset'] + start + SIZE - text['address']]
    masked = set()
    for r in rels:
        masked.update(range(r['offset'], r['offset'] + 4))
    res = resolve(data, rels, n)
    placed = place(body, res, start)
    return {
        'start': start, 'end': start + SIZE, 'bytes': SIZE, 'model': 'drop_in_place::<Route<%d>>' % n,
        'fde_extent': list(fde_extent(data, start)),
        'rebuilt_bytes': len(body), 'raw_equal_bytes': sum(1 for a, c in zip(body, tgt) if a == c),
        'masked_bytes': len(masked),
        'unmasked_equal': len(body) == SIZE and all(body[i] == tgt[i] for i in range(SIZE) if i not in masked),
        'placed_equal': placed == tgt,
        'target_body_sha256': sha(tgt), 'rebuilt_sha256': sha(body), 'placed_sha256': sha(placed),
        'relocations': [{k: (hex(v) if k == 'destination' else v) for k, v in r.items()} for r in res],
    }


def records(data, blob, rels_by_n):
    offs = {n: o for n, _k, o in MODELS}
    recs = []
    for start, n in TARGETS:
        rec = check(blob[offs[n]:offs[n] + SIZE], rels_by_n[n], data, start, n)
        rec['source_offset'] = offs[n]
        rec['source_body_sha256'] = rec['rebuilt_sha256']
        recs.append(rec)
    return recs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--generate')
    ap.add_argument('--object')
    ap.add_argument('--verify', action='store_true')
    a = ap.parse_args()
    data = open(TARGET, 'rb').read()
    if a.generate:
        objs = object_bodies(a.generate)
        blob = b''.join(objs[n][1] for n, _k, _o in MODELS)
        rels_by_n = {n: objs[n][2] for n, _k, _o in MODELS}
        doc = {'target_sha256': sha(data), 'sections': [objs[n][0].split('17h')[0] for n, _k, _o in MODELS],
               'rebuilt_sha256': sha(blob), 'records': records(data, blob, rels_by_n)}
        open(BIN, 'wb').write(blob)
        with open(OUT, 'w') as f:
            json.dump(doc, f, indent=1)
            f.write('\n')
    doc = json.load(open(OUT), object_pairs_hook=_strict_object_pairs_265_0004)
    blob = open(BIN, 'rb').read()
    rels_by_n = dict()
    for rec in doc['records']:
        n = int(rec['model'].split('<')[2].split('>')[0])
        rels_by_n[n] = [{k: r[k] for k in ('offset', 'type', 'addend', 'symbol')} for r in rec['relocations']]
    if a.object:
        objs = object_bodies(a.object)
        same = all(objs[n][1] == blob[o:o + SIZE] and objs[n][2] == rels_by_n[n] for n, _k, o in MODELS)
        print('fresh objects equal route-rebuilt.bin and match.json relocations:', same)
        if not same:
            return 1
    again = records(data, blob, rels_by_n)
    ok = (sha(data) == doc['target_sha256'] and sha(blob) == doc['rebuilt_sha256'] and again == doc['records']
          and all(r['placed_equal'] and r['unmasked_equal'] and r['fde_extent'] == [r['start'], r['end']]
                  for r in again))
    for r in again:
        print('%s %s..%s: %d B, raw equal %d, masked %d, unmasked equal %s, placed equal %s, FDE %s'
              % (r['model'], hex(r['start']), hex(r['end']), r['bytes'], r['raw_equal_bytes'], r['masked_bytes'],
                 r['unmasked_equal'], r['placed_equal'], [hex(x) for x in r['fde_extent']]))
        for x in r['relocations']:
            print('  +%3d type %d %s -> %s (%s)' % (x['offset'], x['type'], x['symbol'][:60], x['destination'],
                                                    x['resolution']))
    print('match.json reproduces:', again == doc['records'])
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
