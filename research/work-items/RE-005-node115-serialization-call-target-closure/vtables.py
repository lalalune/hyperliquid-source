"""Function pointers inside the .data.rel.ro objects that the 192 serialization codecs reference (issue #3929).

For every .data.rel.ro destination of RE-005-node115-serialization-data-references/references.tsv, the covering
registered data window gives the object's extent. Every R_X86_64_RELATIVE relocation of .rela.dyn inside that
extent is a slot; a slot whose addend is an .eh_frame function start is a code pointer (a vtable or callback
slot). Each code pointer target is classified like targets.tsv: counted (a counted serialization codec),
registered (a node115 code window starts there) or unregistered, with the compare state of the window of exactly
that extent in research/catalogue/byte-coverage.json. Other slots point at data (Location file names and
similar) and are counted by section.
Usage: python3 vtables.py [--out DIR]   writes vtable-targets.tsv (to DIR if given) and prints a summary.
"""
import collections
import csv
import glob
import json
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(PACKET))
import calltargets as ct  # noqa: E402

REFS = ROOT / 'research/work-items/RE-005-node115-serialization-data-references/references.tsv'


def data_windows():
    out = []
    for path in sorted(glob.glob(str(ROOT / 'research/data-windows/*.json'))):
        for w in json.loads(Path(path).read_text()).get('data_windows', []):
            if w.get('target', 'node115') == 'node115':
                out.append((w['address'], w['size'], w['id']))
    return out


def main():
    out = Path(sys.argv[sys.argv.index('--out') + 1]) if '--out' in sys.argv else PACKET
    fs = dict((f[0], f) for f in ct.decode.load())
    counted = ct.counted_set()
    reg = ct.registry()
    state = ct.compare_state()
    with ct.ELF.open('rb') as fh:
        elf = ELFFile(fh)
        rel = dict((r['r_offset'], r['r_addend']) for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                   if r['r_info_type'] == 8)
        secs = [(s.name, s['sh_addr'], s['sh_addr'] + s['sh_size']) for s in elf.iter_sections() if s['sh_addr']]
    dests = [int(r['address'], 16) for r in csv.DictReader(REFS.open(), delimiter='\t') if r['section'] == '.data.rel.ro']
    wins = data_windows()
    rows, other, objs = [], collections.Counter(), set()
    for d in dests:
        cover = [w for w in wins if w[0] <= d < w[0] + w[1]]
        if len(cover) != 1:
            raise SystemExit('%#x: %d covering data windows' % (d, len(cover)))
        lo, size, wid = cover[0]
        if (lo, size) in objs:
            continue
        objs.add((lo, size))
        for slot in range(lo, lo + size, 8):
            if slot not in rel:
                continue
            t = rel[slot]
            if t in fs:
                w = reg.get(t)
                cls = 'counted' if t in counted else 'registered' if w else 'unregistered'
                comp = 'serialization' if t in counted else (w['component'] + ('/' + w['dependency'] if w.get('dependency') else '')) if w else ''
                rows.append(dict(object_va=hex(lo), data_window=wid, slot_va=hex(slot), target_va=hex(t),
                                 size=fs[t][1] - t, cls=cls, component=comp, window_id=w['id'] if w else '',
                                 compare_state=state.get((t, fs[t][1]), 'uncompared')))
            else:
                other[next((n for n, a, b in secs if a <= t < b), '?')] += 1
    with (out / 'vtable-targets.tsv').open('w', newline='') as fh:
        wr = csv.DictWriter(fh, list(rows[0]), delimiter='\t', lineterminator='\n')
        wr.writeheader()
        wr.writerows(rows)
    targets = dict((r['target_va'], r) for r in rows)
    print('data objects %d, code-pointer slots %d, distinct targets %d, data-pointer slots %s'
          % (len(objs), len(rows), len(targets), dict(sorted(other.items()))))
    print('targets by class', dict(collections.Counter(r['cls'] for r in targets.values())))
    print('targets by compare state', dict(collections.Counter(r['compare_state'] for r in targets.values())))
    for r in sorted(targets.values(), key=lambda r: r['target_va']):
        if r['compare_state'] != 'raw-equal':
            print('  not raw-equal', r['target_va'], r['size'], r['cls'], r['component'], r['compare_state'])


if __name__ == '__main__':
    main()
