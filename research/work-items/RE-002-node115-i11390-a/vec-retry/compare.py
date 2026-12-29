"""Retry dispatch, byte-vector growth and differential Write probe."""
import json
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
from runpy import run_path
from struct import pack
from subprocess import check_output
from tempfile import TemporaryDirectory

here = Path(__file__).resolve().parent
prior = here.parent/'cursor-string'
with redirect_stdout(StringIO()) as log:
    s = run_path(str(prior/'compare.py'))
require, code, node, e, c, std, md = (s[k] for k in 'require code node e c std md'.split())
require(log.getvalue()==(prior/'offline.log').read_text(encoding="utf-8"))
digest = std['digest']
print('RE-002 #11390 Linux x86-64 #115',digest(node),'prior',digest(log.getvalue().encode()))
rel = c['relative']
direct, adapter, reserve, grow = 0x5ca8b10, 0x5ca5b30, 0x5c7f850, 0x5c8b9f0
require(rel(0x64c38d8+56)==direct and rel(0x64c38d8+72)==0x5caca20)
require(rel(0x64c2e30+24)==adapter and rel(0x64df6f0)==0x1680500)
require(rel(0x64df498)==0x141e264)
ctx = std['ctx']
layout = json.loads((here.parents[1]/'RE-002-node115-rawvec-layout-link/linked-comparison.json').read_bytes())
require(layout['target_sha256']==digest(node))
selected = False
require(list(ctx['slots']['memcpy'])==[0x64df508])
for pc in [0x5caca20,direct,adapter,reserve,grow]:
    xs = list(md.disasm(code(pc),pc))
    require(xs[-1].address+xs[-1].size==e['fde'][pc]['end'])
    print('FDE',hex(pc),hex(e['fde'][pc]['end']))
    for x in xs:
        print(hex(x.address),x.bytes.hex(),f'{x.mnemonic} {x.op_str}'.rstrip())
        if x.address==0x5caca41:
            require(x.address+x.size+x.disp==0x64c2e30)
            selected = True
require(selected)
require(code(direct)[24:49]==code(adapter)[24:49] and
        code(direct)[53:95]==code(adapter)[53:95] and code(direct)[99:]==code(adapter)[99:])
for pc,i in [(direct,2237),(adapter,1716),(reserve,420)]:
    raw = std['sections'][i].data()
    print('OBJECT',i,std['sections'][i].name)
    placed = bytearray(raw)
    for r in std['rel'][i].iter_relocations():
        sym = ctx['symbol'](r)
        key = sym.name or sym['st_shndx']
        if str(key).endswith('12handle_error'):
            require(layout['fixed_bindings'][key]==0x64df498)
            key = 'error'
        kind,a = {420:(4,reserve),1000:(4,grow),'memcpy':(9,0x64df508),'error':(9,0x64df498)}[key]
        k = r['r_offset']
        require(r['r_info_type']==kind and r['r_addend']==-4 and raw[k:k+4]==bytes(4))
        placed[k:k+4] = pack('<i',a-pc-k-4)
        print('PLACE',k,kind,key,hex(a))
    e['check']('TEXT',raw,placed,code(pc))
    ctx['frame'](pc,i)

base = here.parents[1]/'RE-002-node115-thinlto-std-vendor-census'
row, = [r for r in json.loads((base/'census.json').read_bytes())['records'] if r['start']==grow]
require(row['end']==grow+len(code(grow)) and std['sections'][1000].name.endswith(row['symbol'].split('.llvm.')[0]))
k = row['source_offset']
raw = (base/'bodies.bin').read_bytes()[k:k+len(code(grow))]
require(digest(raw)==row['source_body_sha256'])
print('REJECT published',len(std['sections'][1000].data()),'vs',len(raw),row['cgu'],k)
placed = bytearray(raw)
for r,name in zip(row['relocations'],['rallocx','realloc','mallocx','malloc'],strict=True):
    k = r['offset']
    require((r['kind'],r['addend'],r['width'])==(9,-4,4) and raw[k:k+4]==bytes(4))
    a = layout['fixed_bindings']['_rjem_'+name]
    require(rel(a)==layout['allocator_helpers']['_rjem_'+name])
    placed[k:k+4] = pack('<i',a-grow-k-4)
    print('PLACE',k,name,hex(a))
e['check']('THIN',raw,placed,code(grow))
require(code(adapter)!=code(direct) and code(grow)!=std['sections'][1000].data())

# Unsigned JA, CMOVA, CMOVBE with size=alignment=1, valid Vec inputs.
def project(cap, used, n):
    if n<=cap-used:
        return used+n,cap
    demand = used+n
    doubled = cap*2
    candidate = demand if demand>doubled else doubled
    new = 8 if candidate<=8 else candidate
    require(new<1<<63)
    return demand,new


compiler = check_output(['rustc','-Vv']).decode()
require('59807616e1fa2540724bfbac14d7976d7e4a3860' in compiler)
print(compiler.strip())
with TemporaryDirectory(dir='work') as tmp:
    exe = Path(tmp)/'probe'
    check_output(['rustc','--edition=2021','-O',str(here/'probe.rs'),'-o',str(exe)])
    out = check_output([str(exe)])
seen = {}
for line in out.splitlines():
    cap, used, n, retry, size, new = map(int,line.split())
    require((size,new)==project(cap,used,n))
    seen[cap,used,n,retry] = (size,new)
require(len(out.splitlines())==294 and len(seen)==222)
for key in sorted(seen):
    print('CASE',*key,*seen[key])
require(all((*key[:3],1-key[3]) in seen for key in seen))
require(project(8,8,1)!=(9,9) and project(0,0,1)!=(1,4))
print('PASS',len(seen),'distinct cases',digest(out),'reject exact-only growth and floor four')
