"""Follow the frame's symbol callback and short-backtrace state changes."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from runpy import run_path

prior = Path(__file__).resolve().parent.parent/'display-backtrace'
with redirect_stdout(StringIO()) as log:
    e = run_path(str(prior/'compare.py'))
require, digest, compare, ctx, sections, rel, body, delta, node, old = (
    e[k] for k in 'require digest compare ctx sections rel body delta node old'.split())
require(log.getvalue()==(prior/'offline.log').read_text(encoding="utf-8"))
print('RE-002 #11390 #115',digest(node),'display',digest(log.getvalue().encode()))
pc = 0x5c806c0
e['edge'](0x5c817e0,156,0x64c2f50)
e['edge'](0x5c817e0,168,0x5c6c280)
e['table'](2851,0x64c2f50,[(549,0x5c82410),(460,pc)])
bindings = e['bindings'] | {460:(4,pc),2641:(4,0x5cac060),1081:(9,0x64ec660)}
for slot,a in [(0x64df6c8,0x1689420),(0x64df6f0,0x1680500),
               (0x64ec660,0x5c907d0),(0x64dfca8,0x16815e0)]:
    require(ctx['writers'][slot]==a)
    print('RELATIVE',hex(slot),hex(a))
for k,a in [(127,0x64df6c8),(186,0x64df6f0),(344,0x64dfca8)]:
    r, = [r for r in rel[460].iter_relocations() if r['r_offset']==k]
    name = ctx['symbol'](r).name
    if k!=186:
        packet = 'std-float' if k==344 else 'sysroot-shared-bindings'
        linked = old['linked'](ctx['writers'][a],packet)
        if k==127:
            require('impj' in name and 'impy' in linked and name.endswith('7Display3fmt'))
            print('SHARED integer Display',name,linked)
        else:
            require(name==linked)
    else:
        require(bindings[name]==(9,a))
    bindings[name] = (9,a)
for k,i,a in [(98,2889,0x949089),(173,2747,0x446183),(413,2887,0x949053),(458,2888,0x94906d)]:
    bindings[i] = (2,e['e']['literal'](460,k,a))
require(len(body(0x5c907d0))==211 and len(sections[1081].data())==209)
print('NEGATIVE Symbol::name',len(sections[1081].data()),len(body(0x5c907d0)))
require(old['place'](0x5c82410,549,bindings)==1)
raw = sections[460].data()
pred = bytearray(raw)
fields = list(rel[460].iter_relocations())
require(len(fields)==15)
for r in fields:
    k = r['r_offset']
    s = ctx['symbol'](r)
    j = s['st_shndx']
    key = s.name if j=='SHN_UNDEF' else j
    kind,a = bindings[key]
    # The merged string literal was resolved at the symbol, not section, VA.
    require((s['st_value']!=0)==(k==173 and j==2747))
    require(r['r_info_type']==kind and r['r_addend']==-4 and pred[k:k+4]==bytes(4))
    pred[k:k+4] = delta(a-pc-k-4)
    print('FIELD',k,kind,key,s['st_value'],hex(a))
compare(body(pc),pred,range(len(raw)))
print('SYMBOL',hex(pc),raw.hex(),pred.hex(),'raw',sum(x==y for x,y in zip(raw,pred)))
ctx['frame'](pc,460)
code = body(pc)
for off,needle,length in [(413,0x949053,26),(458,0x94906d,28)]:
    compare(code[off+4:off+9],b'\xbe'+delta(length),range(5))
    other = 0x949053 if length==28 else 0x94906d
    require(code[off:off+4]!=delta(other-pc-off-4))
for a,target in [(0x5c80877,0x5c80880),(0x5c8087e,0x5c808ea),
                 (0x5c80885,0x5c80904),(0x5c808a0,0x5c808f9),(0x5c808a7,0x5c808ea)]:
    k = a-pc
    op = 0xeb if target==0x5c808ea else 0x74
    compare(code[k:k+2],bytes([op,target-a-2]),[0,1])
    print('BRANCH',hex(a),hex(target))
for k,flag in [(0x5c80879-pc,1),(0x5c808a2-pc,0)]:
    compare(code[k:k+5],bytes.fromhex('41c64500')+bytes([flag]),range(5))
print('PASS two symbol slots, marker order, lengths, state transitions and corruption checks')
