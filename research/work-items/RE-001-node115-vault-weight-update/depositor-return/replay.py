from bridge import Bridge, move, image, here, read
from unittest.mock import patch
from itertools import product
import runpy, random, struct, hashlib

moves = runpy.run_path(str(here.parent/'base-movements/replay.py'))
base=moves['base']
base['window'](move.OWNER,move.EXT_END,0x44aee4c,0x44aeff2)
base['window'](0x44ad9e0,0x44ae31f,0x44ae056,0x44ae0a6)
binary=move.Image(base['data'])
layout,vm=move.Layout(binary),move.machine(binary)
bridge=Bridge(image)
rng=random.Random(392502)
inputs,expected=[],[]
leader,vault=bytes([7])*20,bytes([3])*20
hi=2**63-1
for who,head,amount,initial,ratio in product([6,8,7],range(4),[0,1,999999,2**53+1,hi],
                                             [0,1,1000000],[0.5,1e-7,float('inf')]):
    source=bytes([who])*20
    aux=rng.randbytes(12)
    value=struct.pack('<d',ratio)+rng.randbytes(40)
    c=move.gen_case(0,layout)
    c.update(mode=0,addr=vault,key=source,leader=leader,pol=1,r9=1,amount=amount,
             bal=0,children=[],set_count=0,set_root0=False,entries={leader:value},
             kind='ring',ring_cap=4,ring_head=head,aux=aux,avail=hi)
    bridge.initial=initial
    with patch.object(move,'install_stubs',bridge.install),patch.object(move,'value_of',lambda c,k: initial):
        got,_,_=move.run_case(vm,layout,c)
    if not (got['regs_ok'] and not got['panic']):
        raise AssertionError(got['calls'])
    start,n=(vm.load(move.VAULT_AT+j,8) for j in (96,104))
    if not (n==1+(who!=7) and start<4):
        raise AssertionError()
    records=[]
    for j in range(n):
        at=move.RING_AT+72*((start+j)%4)
        records.append(read(vm,at,20)+read(vm,at+24,48))
    if not ([r[:20] for r in records]==sorted({source,leader})):
        raise AssertionError()
    line=(got['regions']['out'][:36]+b''.join(records)).hex()
    inputs.append(' '.join(map(str,[who,amount,initial,*aux,*value]))+'\n')
    expected.append(line)
    if len(inputs)%180==2:
        print(inputs[-1].strip(),'=>',start,line)
print(len(expected),hashlib.sha256(('\n'.join(expected)+'\n').encode()).hexdigest())
for level in (0,3):
    moves['build'](here/'probe.rs',inputs,expected,level)
for edit in [('tail[16..28].copy_from_slice(&seed);',''),
             ('let updated = unsigned.checked_add(amount)','let updated = unsigned.checked_add(0)'),
             ('value.ratio = ratio;', 'value.ratio = 0.0;')]:
    moves['build'](here/'probe.rs',inputs,expected,3,edit)
