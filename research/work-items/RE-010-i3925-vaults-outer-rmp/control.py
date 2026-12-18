"""Hold one Cargo setting fixed and compare the Vault reader and visitor."""
import io
import runpy
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

mod = runpy.run_path(str(Path(__file__).with_name('check.py')))
v, seq = mod['v'], mod['seq']
data = v.load_target()
fdes = mod['extents'](data)
print(v.TARGET_SHA256)
paths = [Path(p) for p in sys.argv[1:]]
assert len({p.resolve() for p in paths}) == len(paths) == 5
for setting, out in zip(('4 rmp', '4 rmp,content', '8 rmp', '16 rmp', '16 rmp,content'), paths):
    mem = (out/'release/family_b_bin').read_bytes()
    symbols = ELFFile(io.BytesIO(mem)).get_section_by_name('.symtab')
    ranges = mod['extents'](mem)
    for part in ('any_inner','visit_seq'):
        sym, = [s for s in symbols.iter_symbols() if '5VaultN' in s.name and
                part in s.name and s['st_size']>1000]
        (_,body,slots), = seq['objects'](out,[sym.name.encode()])
        a = sym['st_value']
        assert ranges[a]['end']-a == len(body) == sym['st_size']
        assert mod['masked'](body,slots,mod['read'](mem,a,len(body)))
        matches = mod['hits'](data,fdes,body,slots)
        print(setting,part,len(body),v.sha(body),len(slots),[hex(x) for x in matches])
