'''Length of cmp_by instances whose one-byte type is replaced: bool by u8, and the two-way key by a three-way one.'''
import re
import shutil
import tempfile
from pathlib import Path
import rebuild

SWAPS = {'hash20_bool: [u8; 20], bool': 'u8', 'hash32_bool: [u8; 32], bool': 'u8', 'string_bool: String, bool': 'u8',
         'switch_options: Switch, Options': 'Side'}
home = rebuild.HERE
text = (home / 'probe/node.rs').read_text()
for old, new in SWAPS.items():
    rebuild.need(text.count(old) == 1, old)
    text = text.replace(old, old.replace('Switch', new) if new == 'Side' else old.replace('bool;', '').removesuffix('bool') + new)
head, tail = text.split('instances! { cmp Ordering;')
text = head + 'instances! { cmp Ordering;' + tail.replace('u64_bool: u64, bool', 'u64_bool: u64, u8')
with tempfile.TemporaryDirectory() as tmp:
    shutil.copytree(home / 'probe', Path(tmp) / 'probe')
    (Path(tmp) / 'probe/node.rs').write_text(text)
    out = Path(tmp) / 'out'
    out.mkdir()
    rebuild.HERE = Path(tmp)
    rebuild.rustc(out)
    objects = [rebuild.Object(p.read_bytes()) for p in sorted(out.glob('*.rcgu.o'))]
find = {name: o for o in objects for name in o.fn}
for item in rebuild.SPEC['functions']:
    name = next((n for n in ('hash20_bool', 'hash32_bool', 'string_bool', 'switch_options', 'u64_bool') if n in item['user']), None)
    if name and 'cmp' in item['user']:
        user, = [n for n in find if re.search(item['user'], n)]
        called, = {r['symbol'] for r in find[user].function(user)[1] if '_by17h' in r['symbol']}
        start = int(item['targets'][0], 16)
        print(name, 'with u8' if name != 'switch_options' else 'with a three-way key', find[called].fn[called][4],
              'bytes, target', rebuild.Node().fde[start]['end'] - start)
