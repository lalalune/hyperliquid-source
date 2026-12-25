"""Compare object_drop::<hyper::Error> and drop_in_place::<hyper::Error> from the probe with node 115. Reads files only.

Every byte outside the probe's relocation fields must be equal, and every relocation must resolve in #115 to the
function its probe symbol names (direct calls by rel32, GOT calls through the .rela.dyn RELATIVE addend of the slot).
Usage: python3 match.py   (writes census.json)
"""
import bisect
import glob
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TARGETS = {'_ZN6anyhow5error11object_drop17h': 0x16BF930, '_ZN4core3ptr40drop_in_place$LT$hyper..error..Error$GT$17h': 0x16B8E10}
WANT = [('LazyLock', 'LazyLock'), ('_rjem_sdallocx', 'sdallocx'), ('_Unwind_Resume', 'Unwind_Resume'),
        ('panic_in_cleanup', 'panic_in_cleanup'), ('drop_in_place$LT$hyper..error..Error$GT$', 'drop_in_place$LT$hyper..error..Error$GT$')]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    if digest(raw) != SHA:
        raise SystemExit('target SHA-256 mismatch')
    parts = [s for s in sections(raw) if s['address']]
    ends = dict((f['start'], f['end']) for f in fde_extents(raw)[1] if f['section'] == '.text')
    (rela,) = [s for s in parts if s['name'] == '.rela.dyn']
    relative = {}
    for at in range(rela['offset'], rela['offset'] + rela['size'], 24):
        o, info, a = struct.unpack_from('<QQq', raw, at)
        if info == 8:
            relative[o] = a

    def read(va, n):
        for s in parts:
            if s['address'] <= va < s['address'] + s['size'] and s['name'] != '.bss':
                at = s['offset'] + va - s['address']
                return raw[at:at + n]
        raise SystemExit('unmapped ' + hex(va))

    named = {s['name']: s for s in parts}
    plt, rplt, dsym, dstr = named['.plt'], named['.rela.plt'], named['.dynsym'], named['.dynstr']
    jump = {}
    for at in range(rplt['offset'], rplt['offset'] + rplt['size'], 24):
        o, info, a = struct.unpack_from('<QQq', raw, at)
        name_at = struct.unpack_from('<I', raw, dsym['offset'] + (info >> 32) * 24)[0] + dstr['offset']
        jump[o] = raw[name_at:raw.index(b'\0', name_at)].decode()

    def plt_name(dest):
        if not plt['address'] <= dest < plt['address'] + plt['size']:
            return None
        code = read(dest, 6)
        if code[:2] != b'\xff\x25':
            return None
        return jump.get(dest + 6 + struct.unpack_from('<i', code, 2)[0])

    windows = []
    for f in ['research/byte-windows.json'] + sorted(glob.glob(str(ROOT / 'research/byte-windows/*.json'))):
        for w in json.loads(Path(ROOT / f).read_text()).get('windows', []):
            if w.get('target') == 'node115' and not w['id'].startswith('node115-i11389-anyhow-hyper-objdrop-'):
                windows.append((w['start'], w['end'], w['id'], w.get('label', '')))
    windows.sort()
    starts = [w[0] for w in windows]

    def owner(a):
        i = bisect.bisect_right(starts, a) - 1
        return windows[i] if i >= 0 and windows[i][0] == a else None

    probe = json.loads((HERE / 'probe.json').read_text())
    bodies = (HERE / 'bodies.bin').read_bytes()
    lines, records, ok = [], [], True
    for f in probe['functions']:
        (start,) = [v for k, v in TARGETS.items() if f['symbol'].startswith(k)]
        n = f['length']
        body = bodies[f['offset']:f['offset'] + n]
        tgt = read(start, n)
        mask = set()
        for r in f['relocations']:
            mask.update(range(r['offset'], r['offset'] + 4))
        diff = [i for i in range(n) if body[i] != tgt[i] and i not in mask]
        good = ends.get(start) == start + n and not diff
        lines.append('function 0x%x %d B fde_end %s raw_equal %s differing bytes outside relocations %d %s' % (
            start, n, hex(ends.get(start, 0)), body == tgt, len(diff), f['symbol'][:70]))
        rels = []
        for r in f['relocations']:
            disp = struct.unpack_from('<i', tgt, r['offset'])[0]
            place = start + r['offset']
            if r['type'] in (2, 4):
                dest = place + 4 + disp + (r['addend'] + 4)
                via = 'rel32'
            elif r['type'] == 9:
                slot = place + 4 + disp + (r['addend'] + 4)
                dest = relative.get(slot)
                via = 'GOT 0x%x' % slot
            else:
                raise SystemExit('unexpected relocation type %d' % r['type'])
            hit = owner(dest) if dest else None
            keys = [k for s, k in WANT if s in r['symbol']]
            imported = plt_name(dest) if dest and not hit else None
            if imported:
                hit = (dest, dest, 'PLT ' + imported, imported)
            fits = bool(hit) and bool(keys) and keys[0] in hit[3]
            good &= fits
            lines.append('  +%d %s -> %s %s %s' % (r['offset'], via, hex(dest) if dest else None,
                                                  hit[2] if hit else 'unregistered', 'fits' if fits else 'MISMATCH ' + r['symbol'][:60]))
            rels.append(dict(offset=r['offset'], width=4, kind=r['type'], addend=r['addend'], symbol=r['symbol'], destination=hex(dest) if dest else None,
                             destination_window=hit[2] if hit else None))
        ok &= good
        existing = owner(start)
        lines.append('  qualifies %s; already registered: %s' % (good, existing[2] if existing else 'no'))
        records.append(dict(start=start, end=start + n, source_offset=f['offset'], source_body_sha256=digest(body), symbol=f['symbol'], offset=f['offset'], length=n,
                            body_sha256=digest(body), target_body_sha256=digest(tgt), raw_equal=body == tgt,
                            qualified=good, already_registered=existing[2] if existing else None, relocations=rels))
    new = [r for r in records if not r['already_registered']]
    lines.append('%d new window(s), %d bytes, %d raw-equal bytes' % (len(new), sum(r['length'] for r in new),
                                                                     sum(r['length'] for r in new if r['raw_equal'])))
    print(chr(10).join(lines))
    if not ok:
        raise SystemExit('comparison failed')
    (HERE / 'census.json').write_text(json.dumps(dict(records=new, checked=records), indent=1) + chr(10))


if __name__ == '__main__':
    main()
