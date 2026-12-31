"""RE-004 #3913. Full node 115 spot fee quote against the shared tracker build."""
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location('perp', HERE.parent/'RE-004-fees-perp-quote/census.py')
perp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(perp)

QUOTE = 0x3c16680
WINDOW_PREFIX = 'node115-fees-spot-quote-3c16680'


def build_delta(records, bodies_sha, census_sha):
    return perp.build_delta(records, bodies_sha, census_sha, quote=QUOTE, directory=HERE,
                            prefix=WINDOW_PREFIX, label='FeeTracker spot quote and prior-rate branch')


def main():
    data = (ROOT/perp.target.BINARY).read_bytes()
    print('node #115', perp.target.check_digest(data))
    img = perp.target.Image(data)
    fs = perp.target.Fdes(img)
    xrefs = perp.trace(img, fs, QUOTE)
    rows, bodies = perp.inspect(img, fs, 'a', QUOTE)
    assert (rows,bodies) == perp.inspect(img, fs, 'b', QUOTE)
    print('Two builds agree. Quote sites', *map(hex, xrefs['sites']))
    for r in rows:
        end = r['end']
        print(hex(r['start']), hex(end), r['compiled'], 'vs', end-r['start'],
              len(r['fields']), 'RELA', r.get('raw_equal','unmatched'))
    result = dict(target_sha256=perp.target.SHA256, records=rows[:1], helpers=rows[1:], xrefs=xrefs)
    for name, blob in [('bodies.bin', bodies), ('census.json', (json.dumps(result,indent=2, sort_keys=True)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(blob)
        assert (HERE/name).read_bytes() == blob, name


if __name__ == '__main__':
    main()
