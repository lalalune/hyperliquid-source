"""Compare both string adapters and bound panic formatting by Cursor capacity."""
import json
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
from runpy import run_path
from struct import pack

root = Path(__file__).resolve().parent.parent
prior = root/'cursor-decimal'
with redirect_stdout(StringIO()) as log:
    c = run_path(str(prior/'compare.py'))
require, e, std, code, node = (c[k] for k in ('require','e','std','code','node'))
require(log.getvalue()==(prior/'offline.log').read_text(encoding="utf-8"))
print('RE-002 #11390 Linux x86-64 #115',sha256(node).hexdigest(),
      'cursor-decimal',sha256(log.getvalue().encode()).hexdigest())
src = root.parent/'RE-009-node115-db-shard-guards'
r = json.loads((src/'records.json').read_bytes())['records'][10]
k = r['source_offset']
raw = bytes.fromhex((src/'rebuilt.hex').read_text(encoding="utf-8"))[k:k+r['source_size']]
require(sha256(raw).hexdigest()==r['source_body_sha256'] and len(raw)==19)
require(r['relocations']==[dict(offset=15,kind=9,addend=-4)])
require(e['sec'][249].name=='.text.'+r['bindings'][0]['symbol'])
slot = c['pad']['bindings'][9,249]
require(c['relative'](slot)==0x167fa70)
print('SOURCE',r['symbol'],k,sha256(raw).hexdigest(),hex(slot))
s = std['sections'][1945]
reloc, = std['rel'][1945].iter_relocations()
require((reloc['r_offset'],reloc['r_info_type'],reloc['r_addend'])==(15,9,-4))
wrapper = e['sec'][932]
require(wrapper.name=='.text.'+std['ctx']['symbol'](reloc).name)
next_rel, = e['rels'][932].iter_relocations()
require(e['symbol'](next_rel).name==r['bindings'][0]['symbol'])
require((next_rel['r_offset'],next_rel['r_info_type'],next_rel['r_addend'])==(14,9,-4))
print('INTERMEDIATE',wrapper.name,wrapper.data().hex())
print('PAD',r['bindings'][0]['symbol'])
require(len(wrapper.data())==18)
count = 0
for pc,f in e['fde'].items():
    if f['end']==pc+18:
        count += 1
        require(code(pc)!=wrapper.data()[:14]+pack('<i',slot-pc-18))
print('STANDALONE 0 of',count,'18-byte FDE starts')
print('ALTERNATIVE',s.name,s.data().hex())
twins = [0x15ebba0,0x5ca7380]
for pc,other in zip(twins,reversed(twins)):
    target = code(pc)
    field = pack('<i',slot-pc-19)
    require(raw[15:]==bytes(4))
    print('BODY',hex(pc),hex(pc+len(target)))
    e['check']('TEXT',raw,raw[:15]+field,target)
    require(code(other)!=target)
    wrong = s.data()[:15]+field
    diff = [i for i,(a,b) in enumerate(zip(wrong,target)) if a!=b]
    require(diff and max(diff)<15)
    print('REJECT other placement and placed non-LTO',wrong.hex(),diff)
    std['ctx']['frame'](pc,1945)
    f = e['fde'][pc]
    frame = e['record'](node,f['fde'])
    source = e['record'](std['ctx']['buf'],0x5d54)
    require(len(source)==20 and f['cie']==0xca6ed8)
    pred = source[:4]+pack('<Ii',f['fde']+4-f['cie'],pc-f['fde']-8)+source[12:]
    e['check']('UNWIND',source,pred,frame)

md = c['pad']['md']
# Compose published-object MOV dataflow up to each indirect tail.
def transfer(body, state):
    ops = list(md.disasm(body,0))
    require(ops[-1].address==len(body)-6 and ops[-1].bytes==bytes.fromhex('ff2500000000'))
    for x in ops[:-1]:
        require(x.mnemonic=='mov')
        dst,src = x.op_str.split(', ')
        if src.startswith('qword ptr'):
            require(state['rdi']=='slice')
            val = {'qword ptr [rdi]':'ptr','qword ptr [rdi + 8]':'len'}[src]
        else:
            val = state[src]
        state[dst] = val
    out = {reg:state[reg] for reg in ['rdi','rsi','rdx']}
    print('TAIL',out)
    return out


inputs = dict(rdi='slice',rsi='formatter')
args = transfer(s.data(),inputs.copy())
require(args==dict(rdi='ptr',rsi='len',rdx='formatter'))
require(transfer(wrapper.data(),args)==transfer(raw,inputs)==dict(rdi='formatter',rsi='ptr',rdx='len'))
ins = {}
for pc,lo,hi in [(twins[1],twins[1],0x5ca7393),(0x167fa70,0x167fa70,0x167fa95),
                 (0x167fa70,0x167fde0,0x167fe01),(0x5c80370,0x5c80440,0x5c80474),
                 (0x5c80370,0x5c804ec,0x5c80561),(0x5ca5a90,0x5ca5aa5,0x5ca5b07),
                 (0x1680500,0x1680666,0x168067a),(0x1680500,0x16806af,0x16806c0)]:
    xs = [x for x in md.disasm(code(pc),pc) if lo<=x.address<hi]
    require(xs[0].address==lo and sum(x.size for x in xs)==hi-lo)
    for x in xs:
        print(hex(x.address),x.bytes.hex(),f'{x.mnemonic} {x.op_str}'.rstrip())
        ins[x.address] = x

mask = ins[0x167fa88].operands[1].imm
require(mask==0x18000000 and not mask & c['flags'])
require(ins[0x167fa8f].operands[0].imm==0x167fde0)
require(ins[0x167fde7].disp==24 and c['relative'](c['table']+24)==0x5ca5a90)
require(ins[0x167fdff].op_str=='rcx')
cap = ins[0x5c8045e].operands[1].imm
require(cap==ins[0x5c80447].operands[1].imm==512 and ins[0x5c80469].operands[1].imm==0)
require(ins[0x168066c].operands[0].imm==0x16806af)
require(ins[0x5c804f2].operands[0].imm==0x5c8058b)
require(ins[0x5c804fb].operands[0].imm==0x5c805e0 and ins[0x5c80518].disp==72)
require(ins[0x5ca5af7].address+7+ins[0x5ca5af7].disp==0x64c39a8)
# Project only the two unsigned selects and the result flag onto lengths.
for a,op,args in [(0x5ca5ab0,'cmp','r12, r14'),(0x5ca5ab6,'cmovb','rdi, r12'),
                  (0x5ca5aba,'sub','r12, rdi'),(0x5ca5ac1,'cmp','r12, rdx'),
                  (0x5ca5ac7,'cmovb','r15, r12'),(0x5ca5ad4,'add','r15, r14'),
                  (0x5ca5b01,'cmp','r12, rbx'),(0x5ca5b04,'setb','al')]:
    require((ins[a].mnemonic,ins[a].op_str)==(op,args))
require(ins[0x5ca5ade].mnemonic=='jae' and ins[0x5ca5ade].operands[0].imm==0x5ca5b01)
template = c['ref'](0x5c804d4)
require(node[template+10]==0xc0)
first = node[template]
require(first==9)
for pos in [0,first,cap-1,cap,cap+1]:
    for size in sorted({0,1,max(0,cap-pos-1),max(0,cap-pos),max(0,cap-pos+1)}):
        left = cap-(cap if cap<pos else pos)
        copied = left if left<size else size
        short = left<size
        require(copied==min(max(0,cap-pos),size) and short==(copied!=size))
        print('BOUND',pos,size,copied,pos+copied,int(short))
print('PASS swapped displacements, register mismatch, text and frame byte flips')
