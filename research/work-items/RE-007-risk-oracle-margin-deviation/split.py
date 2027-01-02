"""Negative controls for cross-crate lookup and result ordering at 0x366e7a0."""
import io
from pathlib import Path
import runpy
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
api = runpy.run_path(str(here/'verify.py'))
sha, require = api['sha'], api['require']
require(sha(api['NODE'].read_bytes()) == api['tier']['SHA'], 'digest')
print('RE-007 risk #3916 0x366e7a0 #115', api['tier']['SHA'])
source = (here/'evaluate.rs').read_text()
split = source.index('#[repr(C)]\npub struct Oracle')
start = source.index('    let copy = *key;')
stop = source.index('    if let Some(v)', start)
lib = source[:split].replace('type Prices', 'pub type Prices').replace('type Table', 'pub type Table')
lib = lib.replace('Asset([u64; 3], u32, u32)', 'Asset(pub [u64; 3], pub u32, pub u32)')
lib = lib.replace('Meta(Vec<Asset>,', 'Meta(pub Vec<Asset>,')
lib = lib.replace('    leverage:', '    pub leverage:').replace('    price:', '    pub price:')
lib += '#[inline]\npub fn lookup(prices: &Prices, copy: Key) -> Option<&Value> {\n'
lib += source[start:stop].replace('let copy = *key;', '').replace('&o.0', 'prices')+'    val\n}\n'
caller = 'use std::collections::BTreeMap; use books::*;\n'+source[split:start]
caller += '    let val = lookup(&o.0, *key);\n'+source[stop:]
flags = api['CMD'].split()[:-3]
library = flags+['--crate-type=rlib', 'books.rs']
binary = api['CMD'].split()+['--extern', 'books=libbooks.rlib']
print(' '.join(library), sha(lib.encode()))
print(' '.join(binary))
for swap, inverse, length in [(False, False, 1091), (True, False, 1069), (True, True, 1072)]:
    src = caller
    if swap:
        src = src.replace('px != 0 && v.price != 0', 'v.price != 0 && px != 0')
    if inverse:
        src = src.replace('if result == 2 && active { 8 } else { 12 }',
                          'if !active || result != 2 { 12 } else { 8 }')
    with tempfile.TemporaryDirectory(dir='work') as d:
        root = Path(d)
        (root/'books.rs').write_text(lib)
        (root/'evaluate.rs').write_text(src)
        for cmd in [library, binary]:
            subprocess.run(cmd, cwd=d, check=True)
        matches = []
        for obj in sorted(root.glob('evaluate.evaluate*.rcgu.o')):
            elf = ELFFile(io.BytesIO(obj.read_bytes()))
            sec = elf.get_section_by_name('.text.evaluate')
            if sec:
                matches.append((elf, sec))
        elf, sec = matches[0]
        require(len(matches) == 1 and sec.data_size == length, 'extent')
        tab = elf.get_section_by_name('.rela.text.evaluate')
        syms = elf.get_section(tab['sh_link'])
        calls = []
        for r in tab.iter_relocations():
            if r['r_info_type'] in (4, 9):
                target = syms.get_symbol(r['r_info_sym'])
                name = target.name or elf.get_section(target['st_shndx']).name
                label, = (label for *_, label in api['CALLS'] if label in name)
                calls.append((r['r_offset'], label))
        require([label for _, label in calls[-2:]] ==
                (['update', 'clear'] if swap else ['clear', 'update']), 'call order')
        print(swap, inverse, sha(src.encode()), sec.data_size, sha(sec.data()), calls)
        print(sec.data().hex())
