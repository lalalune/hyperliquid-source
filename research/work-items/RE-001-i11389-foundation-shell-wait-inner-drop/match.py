"""Compare drop_in_place::<wait_inner::{closure}> from the shell-wait model with #115 0x2ac30e0 and 0x2ca6960.

Reads files only. Every byte outside the probe relocation field must be equal; the GOT relocation must
resolve, through the .rela.dyn RELATIVE addend of its slot, to the registered _rjem_sdallocx window.
Each target must also be called from the registered shell-wait poll window it belongs to.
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
PREFIX = 'node115-i11389-shell-wait-inner-drop-'
SUPERSEDES = 'node115-i3929-hse2-'
TARGETS = [0x2AC30E0, 0x2CA6960]


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    raw = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    if digest(raw) != SHA:
        raise SystemExit('target SHA-256 mismatch')
    parts = [s for s in sections(raw) if s['address']]
    (text,) = [s for s in parts if s['name'] == '.text']
    ends = dict((f['start'], f['end']) for f in fde_extents(raw)[1] if f['section'] == '.text')
    (rela,) = [s for s in parts if s['name'] == '.rela.dyn']
    relative = {}
    for at in range(rela['offset'], rela['offset'] + rela['size'], 24):
        o, info, a = struct.unpack_from('<QQq', raw, at)
        if info == 8:
            relative[o] = a

    def read(va, n):
        return raw[text['offset'] + va - text['address']:][:n]

    windows = []
    for f in ['research/byte-windows.json'] + sorted(glob.glob(str(ROOT / 'research/byte-windows/*.json'))):
        for w in json.loads(Path(ROOT / f).read_text()).get('windows', []):
            if w.get('target') == 'node115' and not w['id'].startswith(PREFIX):
                windows.append((w['start'], w['end'], w['id'], w.get('label', '')))
    windows.sort()
    starts = [w[0] for w in windows]

    def owner(a):
        i = bisect.bisect_right(starts, a) - 1
        return windows[i] if i >= 0 and windows[i][0] <= a < windows[i][1] else None

    tx = read(text['address'], text['size'])
    callers = {}
    for i in range(len(tx) - 5):
        if tx[i] == 0xE8:
            dest = text['address'] + i + 5 + struct.unpack_from('<i', tx, i + 1)[0]
            if dest in TARGETS:
                callers.setdefault(dest, []).append(text['address'] + i)

    (f,) = json.loads((HERE / 'probe.json').read_text())['functions']
    body = (HERE / 'bodies.bin').read_bytes()
    n = f['length']
    lines = ['probe %s %s %d B sha256 %s relocations %s' % (f['object'], f['symbol'][:100], n, digest(body),
             [(r['offset'], r['type'], r['symbol'], r['addend']) for r in f['relocations']])]
    records, ok = [], len(body) == n
    for start in TARGETS:
        tgt = read(start, n)
        mask = set()
        for r in f['relocations']:
            mask.update(range(r['offset'], r['offset'] + 4))
        diff = [i for i in range(n) if body[i] != tgt[i] and i not in mask]
        good = ends.get(start) == start + n and not diff
        lines.append('function 0x%x %d B fde_end %s raw_equal %s differing bytes outside relocations %d' % (
            start, n, hex(ends.get(start, 0)), body == tgt, len(diff)))
        rels = []
        for r in f['relocations']:
            if r['type'] != 9:
                raise SystemExit('unexpected relocation type %d' % r['type'])
            place = start + r['offset']
            slot = place + 4 + struct.unpack_from('<i', tgt, r['offset'])[0] + (r['addend'] + 4)
            dest = relative.get(slot)
            hit = owner(dest) if dest else None
            fits = bool(hit) and hit[0] == dest and r['symbol'] in hit[3]
            good &= fits
            lines.append('  +%d GOT 0x%x -> %s %s %s' % (r['offset'], slot, hex(dest) if dest else None, hit[2] if hit else 'unregistered',
                                                       'fits' if fits else 'MISMATCH'))
            rels.append(dict(offset=r['offset'], width=4, kind=9, addend=r['addend'], symbol=r['symbol'],
                             destination=hex(dest) if dest else None, destination_window=hit[2] if hit else None))
        calls = callers.get(start, [])
        polls = [owner(c) for c in calls]
        poll_ok = bool(calls) and all(p and ('shell-wait' in p[2] or 'Shell wait' in p[3]) for p in polls)
        good &= poll_ok
        for c, p in zip(calls, polls):
            lines.append('  called from 0x%x in %s: %s' % (c, p[2] if p else 'unregistered', p[3][:90] if p else ''))
        existing = owner(start)
        replaces = SUPERSEDES + '%x' % start
        lines.append('  qualifies %s; existing window: %s (this packet supersedes %s)' % (good, existing[2] if existing else 'none', replaces))
        if existing and existing[2] != replaces:
            good = False
        ok &= good
        records.append(dict(start=start, end=start + n, source_offset=0, source_body_sha256=digest(body), symbol=f['symbol'], offset=0, length=n,
                            body_sha256=digest(body), target_body_sha256=digest(tgt), raw_equal=body == tgt, qualified=good,
                            replaces=replaces, callers=[hex(c) for c in calls], relocations=rels))
    lines.append('%d window(s), %d bytes, %d raw-equal bytes, %d relocation-qualified bytes' % (
        len(records), sum(r['length'] for r in records), sum(r['length'] for r in records if r['raw_equal']),
        sum(r['length'] for r in records if r['qualified'])))
    print(chr(10).join(lines))
    if not ok:
        raise SystemExit('comparison failed')
    (HERE / 'census.json').write_text(json.dumps(dict(records=records), indent=1, sort_keys=True) + chr(10))


if __name__ == '__main__':
    main()
