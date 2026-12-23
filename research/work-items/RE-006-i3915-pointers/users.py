"""Review every LEA/GOT consumer found by the inventory before assigning shared objects."""
from collections import Counter
import sys
from pathlib import Path

from cases import CASES, INTERIORS
from source import check

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-fde-component-ownership'))
import ownership

starts = {a for a, _, _ in CASES} | INTERIORS
node, frames, refs = ownership.graph(2)
consumers = {a: set() for a in starts}
for function, _, _, data, _ in refs:
    for address in starts & data:
        consumers[address].add(function)
extent = dict(frames)
code = {}
for row in ownership.load_registry(ownership.ROOT)['windows']:
    if (row['target'] == 'node115' and extent.get(row['start']) == row['end']
            and row.get('comparison_mode') != 'extent-mismatch'):
        code[row['start']] = (row['component'], row.get('dependency', '-'), row['id'])
print('address\tfunction\towner\tdependency\twindow')
for a in sorted(starts):
    for f in sorted(consumers[a]):
        print(hex(a), hex(f), *code.get(f, ('open', '-', '-')), sep='\t')
for a, f, _ in CASES:
    check(f in consumers[a], f'not referenced {a:#x} {f:#x}')
print(len(consumers), 'target addresses,', sum(map(len, consumers.values())), 'references,',
      len(set.union(*consumers.values())), 'distinct users', file=sys.stderr)
print('selected user owners:', Counter(code.get(f, ('open',))[0] for _, f, _ in CASES), file=sys.stderr)
