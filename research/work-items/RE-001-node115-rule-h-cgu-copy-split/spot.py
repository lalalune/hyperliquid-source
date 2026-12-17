"""Print the differing sites of a few windows from split.json, with destinations, FDE lengths and
the first 16 bytes of data, so each verdict can be checked by eye. Read only; static only.

    python3 research/work-items/RE-001-node115-rule-h-cgu-copy-split/spot.py split.json [N]
"""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import split
import byte_progress

doc = json.loads(Path(sys.argv[1]).read_text())
n = int(sys.argv[2]) if len(sys.argv) > 2 else 2
reg = dict((w['id'], w) for w in byte_progress.load_registry(str(split.census.ROOT))['windows'])
shown = dict()
for r in doc['windows']:
    if r['dependency'] or shown.get(r['verdict'], 0) >= n:
        continue
    shown[r['verdict']] = shown.get(r['verdict'], 0) + 1
    w, ref = reg[r['id']], reg[r['reference']]
    rd, wd = split.real_destinations(ref), split.real_destinations(w)
    print(r['verdict'], r['id'], hex(w['start']), 'vs reference', r['reference'], hex(ref['start']), r['sites'])
    for off in sorted(set(rd) & set(wd)):
        a, b = rd[off], wd[off]
        if a == b:
            continue
        k = split.site_kind(a, b, (ref['start'], ref['end']), (w['start'], w['end']))
        extra = ''
        if k.startswith('code'):
            extra = 'fde_len %s %s' % (split.fde_len(a), split.fde_len(b))
        else:
            extra = '%s | %s' % ((split.fbytes(a, 16) or b'').hex(), (split.fbytes(b, 16) or b'').hex())
        print('   +%#x %s %#x %#x %s' % (off, k, a, b, extra))
