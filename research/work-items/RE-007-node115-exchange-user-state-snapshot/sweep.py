'''Rebuild the probe under each source control and print how close snapshot gets to 0x55a22c0 (issue 3920).'''
import sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify as v

t = v.Target()
target = t.read(0x55a22c0, 0x55a254f)
for flags in ('', '--cfg derive_clone', '--cfg nounwind', '--cfg no_sinks'):
    rows = sorted({(len(b), v.bp.compare(b, target, r)['raw_equal_bytes'] if len(b) == len(target) else None)
                   for n, b, r in v.build('probe', flags) if '8snapshot' in n})
    print(f'{flags or "probe as committed"}: snapshot length/raw-equal {rows} against {len(target)}')
