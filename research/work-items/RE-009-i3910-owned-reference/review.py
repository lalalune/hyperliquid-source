"""Apply the existing reference comparator to the actual ThinLTO objects."""
from pathlib import Path
import os
import sys
import json
import hashlib

sys.dont_write_bytecode = True
repo = Path(os.environ['REPO']).resolve()
sys.path.insert(0, str(repo / 'research/work-items/RE-009-i3910-storage-reference-check'))
from verify import check, summary
import refs

WANTED = {'owned': [0x16961b0, 0x1696780], 'hub': [0x57c4420], 'chain': [0x5168300, 0x5b80150], 'drop': [0x51df460, 0x57e1970], 'open': [0x57c6530]}

def text(obj):
    return json.dumps(obj, sort_keys=True, indent=2) + '\n'

def run():
    target = refs.Target()
    library = refs.placer.library()
    for spec in sys.argv[1:]:
        label, name = spec.split('=')
        out = Path(name).resolve()
        rows = refs.windows(out, target, WANTED[label], library)
        for x in rows:
            x.pop('body')
            x['harness'] = 'owned-reference-' + label
            check(target, x)
        # Strip only the scratch checkout prefix. refs.path_tail still sees
        # exactly the compiler's crate, filename, line and column.
        for row in rows:
            for field in row['fields']:
                loc = field['compiled'].get('location')
                if loc and loc[0].startswith(str(Path('repro').resolve()) + '/'):
                    loc[0] = './' + str(Path(loc[0]).relative_to(Path('repro').resolve()))
            check(target, row)
        rows = refs.best(rows)
        print(spec, summary(rows), flush=True)
        for x in rows:
            for f in x['fields']:
                if f['class'] not in refs.SAME:
                    print(x['start'], hex(f['offset']), f['class'], f['to'], str(f['compiled'])[:130],flush=True)
        (out / (label+'.json' if label in ('chain','drop') else 'records.json')).write_text(text(rows))

if __name__ == '__main__':
    run()
