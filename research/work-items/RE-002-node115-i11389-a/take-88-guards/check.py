"""RE-002 #11389. Follow both cleanup edges from the conditional prefix collector."""
from pathlib import Path
import runpy
import subprocess

here = Path(__file__).resolve().parent
env = runpy.run_path(str(here.parent/'descending-pivot-88/link.py'))
h = env['helpers']
body = h['inputs']()
md = h['md']
lines = env['dynamic']()
free = env['unique'](lines,'R_X86_64_RELATIVE','635de30')
plt = subprocess.check_output(['objdump','-d','-j','.plt',env['node']],text=True)
resume, = [int(s.split()[0],16) for s in plt.splitlines() if '<_Unwind_Resume@plt>:' in s]
assert h['sha'](body(0x2ee8820,934)) == '3625c4a52bad320629b85bdef2e6656cba42e03cb7d79a9eacc6a9008b6bb1a5'


def trace(va,size,start,end):
    code = body(va,size)
    ins = list(md.disasm(code,va))
    assert sum(i.size for i in ins) == size
    for i in ins:
        if start <= i.address < end:
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    return {i.address:(i.mnemonic,i.op_str) for i in ins}


outer = trace(0x2f10640,1127,0x2f1097f,0x2f109ed)
assert outer[0x2f109af] == ('mov','qword ptr [rsp + 0x98], 0x1388')
assert outer[0x2f109c5] == ('call','0x2eea5d0')
parent = trace(0x2eea5d0,308,0x2eea5d0,0x2eea704)
assert parent[0x2eea6c0] == ('call','0x2ee8820')
assert parent[0x2eea6e9] == ('call','0x2ee7920')
assert parent[0x2eea6f1] == ('call','0x2ee76e0')


def build(src):
    obj = h['build'](src,450,'')
    code, rel = obj['collect_prefix']
    print('collector',code.hex(),rel)
    linked = [obj[r['symbol'].removeprefix('.text.')] for r in rel[:3]]
    print('slice extent',len(linked[0][0]))
    assert 'InPlaceDstDataSrcBufDrop' in rel[1]['symbol']
    assert 'take..Take' in rel[2]['symbol']
    return (code,rel),linked[1:]


src = (here/'take.rs').read_text(encoding="utf-8")
probe, guards = build(src)
assert build(src) == (probe, guards)
fixed = h['compare'](body(0x2eea5d0,308),*probe)
assert fixed == list(range(199,219))+list(range(220,224))
_, wide = build(src.replace('[u64; 7]', '[u64; 9]'))
bindings = [('u5b$$LP$core..result',4,0x2ee8820),
            ('_rjem_sdallocx',9,free),('_rjem_sdallocx',9,free),
            ('_Unwind_Resume',4,resume)]
for (va,n),pair,neg in zip([(0x2ee7920,86),(0x2ee76e0,115)],guards,wide,strict=True):
    assert len(pair[0]) == n
    placed = env['place'](va,pair,bindings)
    env['measure'](body,va,pair,placed)
    print('104-byte row length',len(neg[0]))
    assert neg[0] != pair[0]
    if len(neg[0]) == n:
        assert h['compare'](body(va,n),*neg)
