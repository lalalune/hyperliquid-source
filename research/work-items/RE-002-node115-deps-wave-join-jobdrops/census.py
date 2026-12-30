"""Register rayon-core StackJob drop glue whose compiled symbol names a probe closure.

census.py                          verify stored records against the authenticated capture
census.py --write BUILD [BUILD2]   select from the build.sh output of RE-002-node115-deps-wave-join-owners

The matcher and gates are those of RE-002-node115-deps-wave-join, unchanged, except the owner rule:
that packet gives no owner to a symbol that names the probe crate (cold_join), which also drops
core::ptr::drop_in_place<rayon_core::job::StackJob<L, {probe closure}, R>>. The drop glue of a StackJob
is rayon-core's type layout; the closure is a stand-in, so only drop glue of rayon_core::job types is accepted here.
"""
from collections import Counter
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location('deps_wave_join', HERE.parent / 'RE-002-node115-deps-wave-join/census.py')
join = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(join)
require = join.require


def owner(symbol):
    if symbol.startswith('_ZN4core3ptr') and 'drop_in_place' in symbol and 'rayon_core..job..' in symbol:
        return 'rayon_core'
    return None


SHARD = 'research/byte-windows/deps-wave-join-jobdrops.json'
join.HERE, join.REL, join.PREFIX, join.owner = HERE, HERE.relative_to(join.ROOT).as_posix(), 'node115-deps-wave-join-jobdrop-', owner


def windows(doc):
    """Registry rows: the generic code is rayon-core's drop glue; closure and result types are probe stand-ins."""
    rows = join.windows(doc)
    for row, r in zip(rows, doc['records']):
        row['label'] = ('rayon_core 1.12.1 core::ptr::drop_in_place<rayon_core::job::StackJob<L, F, R>> '
                        '(L, F and R are probe stand-ins of equal layout and drop shape; the node closure and result are not named)')
        row['dependency'] = 'vendored-crates'
        row['source_kind'] = 'rustc 1.95.0 ThinLTO build of vendored rayon-core with a layout probe (drop glue of rayon_core::job::StackJob)'
    return rows


def main(argv):
    if argv[:1] == ['--write']:
        registry = join.load_registry(join.ROOT)
        results = [join.select(b, registry) for b in argv[1:]]
        require(all(r == results[0] for r in results), 'builds differ')
        blob, doc = results[0]
        (HERE / 'bodies.bin').write_bytes(blob)
        (HERE / 'census.json').write_text(json.dumps(doc, separators=(',', ':')) + '\n', encoding="utf-8")
        print(len(results), 'identical builds;', 'excluded', doc['excluded'])
        (join.ROOT / SHARD).write_text(json.dumps(dict(schema_version=1, windows=windows(doc)), indent=1) + chr(10), encoding="utf-8")
    doc = json.loads((HERE / 'census.json').read_bytes())
    print('verified', json.dumps(join.verify(doc, (HERE / 'bodies.bin').read_bytes())))
    shard = json.loads((join.ROOT / SHARD).read_text(encoding="utf-8"))['windows']
    require(shard == windows(doc), 'shard rows equal the census')
    for r in doc['records']:
        print(hex(r['start']), r['end'] - r['start'], r['raw_equal_bytes'], r['codegen_units'], r['symbol'][:150])


if __name__ == '__main__':
    main(sys.argv[1:])
