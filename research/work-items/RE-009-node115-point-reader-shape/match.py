#!/usr/bin/env python3
"""Relocation-qualified byte match of the rebuilt BlockReader::point with #115 0x2698f40..0x26990ca.

--generate DEPS  read the rebuilt object (point-match.patch build), write point-rebuilt.bin and match.json.
--object DEPS    check that a fresh build's object equals point-rebuilt.bin and match.json relocations.
--verify         recheck match.json and point-rebuilt.bin against the target without any build.

Relocation destinations are resolved without reading displacement bytes of the target window:
direct calls by registered window id, GOT slots through .rela.dyn, _Unwind_Resume through .rela.plt
and its .plt stub. The placed body must equal the target bytes. Static analysis only. MIT.
"""
import argparse, glob, hashlib, json, os, struct, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..'))
sys.path.insert(0, os.path.join(ROOT, 'tools'))
from byte_progress import load_registry  # noqa: E402
from elf_index import sections, unwind_index  # noqa: E402

def _strict_object_pairs_266_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = os.path.dirname(os.path.abspath(__file__))
TARGET = os.path.join(ROOT, 'artifacts/node/115/hl-node')
START, END = 0x2698F40, 0x26990CA
PAT = '11BlockReader5point17'
BIN = os.path.join(HERE, 'point-rebuilt.bin')
OUT = os.path.join(HERE, 'match.json')
# Rebuilt relocation symbol prefix -> how the target destination is resolved.
DIRECT = {
    '_ZN21node115_archive_block6reader4keys6Prefix3key': 'node115-fp-storage-block-26990d0',
    '_ZN7rocksdb2db21DBCommon$LT$T$C$D$GT$10get_pinned': 'node115-vendored-crates-storage-pin-2a0d810',
    '.text._ZN21node115_archive_block6reader13decode_stored': 'node115-fp-storage-errors-26985d0',
}
GOT = {
    'rocksdb_pinnableslice_value': 'node115-rocksdb-link-5d35050',
    'rocksdb_pinnableslice_destroy': 'node115-vendor-5d35010',
    '_rjem_sdallocx': 'node115-native-w3-tls-0320',
}


def sha(b):
    return hashlib.sha256(b).hexdigest()


def object_body(deps):
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    hits = []
    for path in sorted(glob.glob(os.path.join(deps, '*.rcgu.o.rcgu.o'))):
        with open(path, 'rb') as f:
            elf = ELFFile(f)
            for i, sec in enumerate(elf.iter_sections()):
                if sec.name.startswith('.text.') and PAT in sec.name:
                    rels = []
                    symtab = elf.get_section_by_name('.symtab')
                    for rs in elf.iter_sections():
                        if isinstance(rs, RelocationSection) and rs['sh_info'] == i:
                            for r in rs.iter_relocations():
                                sym = symtab.get_symbol(r['r_info_sym'])
                                name = sym.name or elf.get_section(sym['st_shndx']).name
                                rels.append({'offset': r['r_offset'], 'type': r['r_info_type'],
                                             'addend': r['r_addend'], 'symbol': name})
                    hits.append((sec.name, sec.data(), sorted(rels, key=lambda r: r['offset'])))
    if len(hits) != 1:
        raise SystemExit('point sections found: %d' % len(hits))
    return hits[0]


def target_maps(data):
    secs = {s['name']: s for s in sections(data)}
    got = {}
    rd = secs['.rela.dyn']
    ds, st = secs['.dynsym'], secs['.dynstr']
    for pos in range(rd['offset'], rd['offset'] + rd['size'], 24):
        o, info, add = struct.unpack_from('<QQq', data, pos)
        kind, idx = info & 0xFFFFFFFF, info >> 32
        if kind == 8:
            got.setdefault(('rel', add), []).append(o)
        elif kind == 6:
            n = struct.unpack_from('<I', data, ds['offset'] + idx * 24)[0]
            name = data[st['offset'] + n:].split(b'\0', 1)[0].decode()
            got.setdefault(('sym', name), []).append(o)
    plt = {}
    rp = secs['.rela.plt']
    for pos in range(rp['offset'], rp['offset'] + rp['size'], 24):
        o, info, add = struct.unpack_from('<QQq', data, pos)
        n = struct.unpack_from('<I', data, ds['offset'] + (info >> 32) * 24)[0]
        plt[data[st['offset'] + n:].split(b'\0', 1)[0].decode()] = o
    p = secs['.plt']
    stubs = {}
    for a in range(p['address'], p['address'] + p['size'], 16):
        off = p['offset'] + a - p['address']
        if data[off:off + 2] == b'\xff\x25':
            stubs[a + 6 + struct.unpack_from('<i', data, off + 2)[0]] = a
    return secs, got, plt, stubs


def fde_extent(data):
    secs, entries = unwind_index(data)
    row = next(e for e in entries if e['start'] == START)
    eh = next(s for s in secs if s['name'] == '.eh_frame')
    off = eh['offset'] + row['fde'] - eh['address']
    begin = row['fde'] + 8 + struct.unpack_from('<i', data, off + 8)[0]
    size = struct.unpack_from('<I', data, off + 12)[0]
    return begin, begin + size


def resolve(data, rels):
    windows = {w['id']: w for w in load_registry(ROOT)['windows'] if w.get('target') == 'node115'}
    secs, got, plt, stubs = target_maps(data)
    out = []
    for r in rels:
        sym = r['symbol']
        if r['type'] == 4 and sym == '_Unwind_Resume':
            dest, how = stubs[plt[sym]], '.rela.plt JUMP_SLOT %#x, .plt stub' % plt[sym]
        elif r['type'] == 4:
            wid = next(v for k, v in DIRECT.items() if sym.startswith(k))
            dest, how = windows[wid]['start'], 'registered window ' + wid
        elif r['type'] == 9 and sym in GOT:
            wid = GOT[sym]
            slots = got[('rel', windows[wid]['start'])]
            if len(slots) != 1:
                raise SystemExit('GOT slots for %s: %d' % (sym, len(slots)))
            dest, how = slots[0], '.rela.dyn RELATIVE to registered window ' + wid
        elif r['type'] == 9:
            slots = got[('sym', sym)]
            if len(slots) != 1:
                raise SystemExit('GOT slots for %s: %d' % (sym, len(slots)))
            dest, how = slots[0], '.rela.dyn GLOB_DAT ' + sym
        else:
            raise SystemExit('unexpected relocation %r' % r)
        out.append(dict(r, destination=dest, resolution=how))
    return out


def place(body, rels):
    b = bytearray(body)
    for r in rels:
        disp = r['destination'] + r['addend'] - (START + r['offset'])
        struct.pack_into('<i', b, r['offset'], disp)
    return bytes(b)


def check(body, rels, data):
    text = next(s for s in sections(data) if s['name'] == '.text')
    tgt = data[text['offset'] + START - text['address']:text['offset'] + END - text['address']]
    masked = set()
    for r in rels:
        masked.update(range(r['offset'], r['offset'] + 4))
    raw_equal = sum(1 for i, (a, c) in enumerate(zip(body, tgt)) if a == c)
    unmasked_equal = all(body[i] == tgt[i] for i in range(len(tgt)) if i not in masked)
    placed = place(body, resolve(data, rels))
    return {
        'start': START, 'end': END, 'bytes': END - START, 'fde_extent': list(fde_extent(data)),
        'rebuilt_bytes': len(body), 'raw_equal_bytes': raw_equal, 'masked_bytes': len(masked),
        'unmasked_equal': unmasked_equal, 'placed_equal': placed == tgt,
        'target_body_sha256': sha(tgt), 'rebuilt_sha256': sha(body), 'placed_sha256': sha(placed),
        'relocations': [{k: (hex(v) if k == 'destination' else v) for k, v in r.items()}
                        for r in resolve(data, rels)],
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--generate')
    ap.add_argument('--object')
    ap.add_argument('--verify', action='store_true')
    a = ap.parse_args()
    data = open(TARGET, 'rb').read()
    if a.generate:
        name, body, rels = object_body(a.generate)
        rec = check(body, rels, data)
        rec['section'] = name.split('17h')[0]
        open(BIN, 'wb').write(body)
        json.dump(rec, open(OUT, 'w'), indent=1)
        open(OUT, 'a').write('\n')
    rec = json.load(open(OUT), object_pairs_hook=_strict_object_pairs_266_0034)
    body = open(BIN, 'rb').read()
    if a.object:
        name, obody, orels = object_body(a.object)
        same = obody == body and [{k: r[k] for k in ('offset', 'type', 'addend', 'symbol')}
                                  for r in rec['relocations']] == orels
        print('object %s: %d B, sha256 %s, equals point-rebuilt.bin and relocations: %s'
              % (name.split('17h')[0], len(obody), sha(obody), same))
        if not same:
            return 1
    rels = [{k: r[k] for k in ('offset', 'type', 'addend', 'symbol')} for r in rec['relocations']]
    again = check(body, rels, data)
    again['section'] = rec['section']
    ok = again == rec and rec['placed_equal'] and rec['unmasked_equal'] and rec['fde_extent'] == [START, END]
    print('point %#x..%#x: %d B, rebuilt %d B, raw equal %d, masked %d, unmasked equal %s, placed equal %s'
          % (START, END, rec['bytes'], rec['rebuilt_bytes'], rec['raw_equal_bytes'], rec['masked_bytes'],
             rec['unmasked_equal'], rec['placed_equal']))
    print('FDE extent %s; target sha256 %s' % ([hex(x) for x in rec['fde_extent']], rec['target_body_sha256']))
    for r in rec['relocations']:
        print('  +%#05x type %d %s -> %s (%s)' % (r['offset'], r['type'], r['symbol'][:70], r['destination'], r['resolution']))
    print('match.json reproduces:', again == rec)
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main())
