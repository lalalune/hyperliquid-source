'''Length of every eq_by instance when the user crate has another number of codegen units.'''
import re
import tempfile
from pathlib import Path
import rebuild

for units in (1, 2, 3, 4, 5, 16):
    rebuild.SPEC['crates'][1]['flags'][-1] = f'-Ccodegen-units={units}'
    with tempfile.TemporaryDirectory() as tmp:
        rebuild.rustc(Path(tmp))
        objects = [rebuild.Object(p.read_bytes()) for p in sorted(Path(tmp).glob('*.rcgu.o'))]
    find = {name: o for o in objects for name in o.fn}
    sizes = []
    for item in rebuild.SPEC['functions']:
        user, = [n for n in find if re.search(item['user'], n)]
        called = {r['symbol'] for r in find[user].function(user)[1] if '5eq_by17h' in r['symbol']}
        sizes.append('/'.join(str(find[c].fn[c][4]) for c in called) or 'inlined')
    print(units, 'units:', *sizes)
