#!/usr/bin/env python3
"""units.py DUMP N...: replay the codegen-unit merge of a cgusim.py --dump at other unit counts.

DUMP is the JSON written by RE-012-node115-tcp-write-polls/cgusim.py --dump for the state library
(fam_a_decode). For each N it prints the final unit of five initial units of that dump:
1 (serde_json readers, among them SettledOutcomeHistory, Level and Slab), 2 (the L1Map row readers),
13 (Vec::drop of the bucket and row vectors), 12 (BTreeMap::drop) and 33 (RawVec::drop).
The initial unit numbers are those of the dump recorded in cgusim.log.
"""
import importlib.util, json, sys
from pathlib import Path

spec = importlib.util.spec_from_file_location(
    'cgusim', Path(__file__).resolve().parents[2] / 'RE-012-node115-tcp-write-polls' / 'cgusim.py')
cg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cg)
d = json.load(open(sys.argv[1]))
initial = {k: set(v) for k, v in d['initial'].items()}
for n in map(int, sys.argv[2:]):
    for dflt in ([True, False] if n == 16 else [False]):
        _, units = cg.simulate(initial, d['size'], n, dflt)
        where = {u: i for i, (names, _, _) in enumerate(units) for u in names}
        print(n, 'default' if dflt else 'explicit', ' '.join(f'{u}->{where[u]}' for u in (1, 2, 13, 12, 33)))
