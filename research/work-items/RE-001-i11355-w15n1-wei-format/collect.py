# SPDX-License-Identifier: MIT
# One-time, repository-local extraction; replay.py does not depend on this script.
import hashlib, json, struct, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents
from byte_progress import load_registry
p = ROOT / 'artifacts/node/115/hl-node'
b = p.read_bytes()
if not (hashlib.sha256(b).hexdigest() == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'):
    raise AssertionError()
e = ELFFile(p.open('rb'))
secs = list(e.iter_sections())
def read(a, n):
    s = next(s for s in secs if s['sh_type'] != 'SHT_NOBITS' and s['sh_addr'] <= a and a+n <= s['sh_addr']+s['sh_size'])
    o = s['sh_offset'] + a - s['sh_addr']
    return dict(va=a, offset=o, hex=b[o:o+n].hex())
_, fs, _ = fde_extents(b)
starts = [0x434eaa0, 0x46dd7f0, 0x54c8980, 0x54c8710, 0x54c5f30, 0x54c64a0]
records = {'target_sha256': hashlib.sha256(b).hexdigest(), 'functions': {}, 'data': {}, 'relocations': {}}
for a in starts:
    f = next(f for f in fs if f['start'] == a)
    raw = read(f['fde'], 16)
    fb = bytes.fromhex(raw['hex'])
    if not (f['fde']+8+struct.unpack_from('<i',fb,8)[0] == a):
        raise AssertionError()
    if not (struct.unpack_from('<I',fb,12)[0] == f['end']-a):
        raise AssertionError()
    records['functions'][hex(a)] = dict(body=read(a,f['end']-a), fde=raw, end=f['end'])
for a,n in [(0x7cab5e,3),(0x7cab61,1),(0x433a2e,5)]:records['data'][hex(a)]=read(a,n)
for r in e.get_section_by_name('.rela.dyn').iter_relocations():
    if r['r_offset'] in [0x64e0a98,0x64df6f0,0x64df720,0x64e78d0,0x64e78e8]:
        if not (r['r_info_type']==8):
            raise AssertionError()
        records['relocations'][hex(r['r_offset'])]=dict(type=8,addend=r['r_addend'])
reg=load_registry(ROOT)['windows']
records['registered_function_records']=[w for w in reg if w.get('target')=='node115' and w['start'] in [0x1689420,0x1680500,0x167fa70]]
if not (not any(w.get('target')=='node115' and w['start']<=0x434eaa0<w['end'] for w in reg)):
    raise AssertionError()
records['selection']='No registry window covers 0x434eaa0 at collection; existing begin-block packet records a GOT pointer only.'
records['historical_pair']=next(x for x in json.loads((ROOT/'research/work-items/RE-004-node115-rule-h-retire/pairs.json').read_text())['pairs'] if x['id'].endswith('54c8980'))
(HERE/'records.json').write_text(json.dumps(records,indent=2)+'\n')
