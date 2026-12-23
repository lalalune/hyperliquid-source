#!/usr/bin/env python3
"""Harness variants that give 'padding' codecs a later FDE in the same object (RE-005, #3929).

  variant.py OUTDIR           build every variant into OUTDIR and compare its records with node #115
  variant.py --write OUTDIR   also store the equal records in records.json and mark those rows equal in
                              results.tsv (harness column names the variant)

A variant copies a serialization harness packet under work/unwind-variants/, replaces one source file with the
committed file in variants/, and runs the packet's own compile_templates(). Every compiled function of the same
size whose code equals the #115 body outside relocation fields is a candidate, as in unwind.py; a row becomes
'equal' only when a candidate's whole record (range, program, CIE, personality, LSDA, call sites) is equal.
Only the installed rustc and cargo are run; node #115 is parsed, never executed.
"""
import csv
import hashlib
import json
import runpy
import shutil
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
ITEMS = PACKET.parent
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(PACKET))
import unwind_compare_115 as uc  # noqa: E402
import unwind  # noqa: E402

VARIANTS = [
    dict(name='encode-to-vec-val', packet='RE-005-i3929-serialization-encode-to-vec-and-u8x20',
         replace='app.rs', source='variants/encode-to-vec-val-app.rs',
         starts=['0x232bc10', '0x5822f70', '0x58230c0', '0x5823480', '0x58241f0']),
]


def build(v, out):
    work = ROOT / 'work' / 'unwind-variants' / v['name']
    if work.exists():
        shutil.rmtree(work)
    shutil.copytree(ITEMS / v['packet'], work, ignore=shutil.ignore_patterns('__pycache__'))
    shutil.copy(PACKET / v['source'], work / v['replace'])
    target = out / (v['name'] + '-target')
    runpy.run_path(str(work / 'rebuild.py'))['compile_templates'](target_dir=target)
    objs = sorted((target / 'release/deps').glob('app-*.o'))
    shutil.rmtree(work)
    return [(hashlib.sha256(p.read_bytes()).hexdigest()[:16], uc.Object(p.read_bytes())) for p in objs]


def main(argv):
    write = '--write' in argv
    out = Path([a for a in argv if not a.startswith('--')][0]).resolve()
    target = uc.load_target()
    records = json.loads((PACKET / 'records.json').read_text())
    rows = list(csv.DictReader((PACKET / 'results.tsv').open(), delimiter='\t'))
    by = dict((r['start'], r) for r in rows)
    changed = 0
    for v in VARIANTS:
        objs = build(v, out)
        for start in v['starts']:
            a = int(start, 16)
            frame = target.frame(a)
            code = target.body(a, frame['range'])
            best = None
            for h, obj in objs:
                places = list(obj.frame_places())
                for names, s, off, size in obj.functions():
                    if size != frame['range']:
                        continue
                    body, fields = obj.body(s, off, size)
                    if not (uc.same_code(body, fields, code) and obj.relaxed(s, off, body, code)):
                        continue
                    have = obj.frame(s, off)
                    diff = uc.differences(have, frame)
                    print('%s %s %s %s fde %d of %d: %s' % (v['name'], start, h, names[0], places.index((s, off)),
                                                           len(places), ', '.join(diff) or 'equal'))
                    if not diff and best is None:
                        best = (h, names[0], have)
            print('%s %s: %s (was %s)' % (v['name'], start, 'equal' if best else 'not equal', by[start]['result']))
            if best and write:
                records[start] = unwind.encode(best[2])
                by[start].update(result='equal', harness='RE-005-node115-serialization-unwind-records@variant.py:'
                                 + v['name'], object=best[0], symbol=best[1])
                changed += 1
    if write:
        with (PACKET / 'results.tsv').open('w', newline='') as fh:
            w = csv.DictWriter(fh, ['start', 'bytes', 'result', 'harness', 'object', 'symbol'], delimiter='\t',
                               lineterminator='\n')
            w.writeheader()
            w.writerows(rows)
        (PACKET / 'records.json').write_text(json.dumps(records, indent=0, sort_keys=True) + '\n')
        print('rows set equal: %d' % changed)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
