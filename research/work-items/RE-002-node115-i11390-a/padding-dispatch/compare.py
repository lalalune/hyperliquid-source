"""Resolve the integer and string padding tables and their count helper."""
from contextlib import redirect_stdout
from hashlib import sha256
from io import StringIO
from pathlib import Path
from runpy import run_path
from struct import pack
import capstone as cs

prior = Path(__file__).resolve().parent.parent/'slice-diagnostics-frames'
with redirect_stdout(StringIO()) as log:
    parent = run_path(str(prior/'compare.py'))
e = parent['env']
require, check, sec, node, code = (e[k] for k in ('require','check','sec','node','code'))
require(log.getvalue()==(prior/'offline.log').read_text(encoding="utf-8"))
print('RE-002 #11390 Linux x86-64 #115',sha256(node).hexdigest(),
      'parent',sha256(log.getvalue().encode()).hexdigest(),'capstone',cs.__version__)
pcs = {215:0x167e9d0,249:0x167fa70,353:0x1681020,458:0x1686260}
tables = {217:0x46d76c,251:0x46d78c}
constants = {176:0x455d90,192:0x455ff0,208:0x455d90,224:0x455ff0,
             240:0x455d90,256:0x455ff0,272:0x451220}
bindings = parent['bindings']
require(bindings[9,215]==0x64dfa00 and bindings[9,249]==0x64df720)
slot = e['slot'](pcs[353])
md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
md.detail = True
print('POOL',sec[107].name,sec[107]['sh_entsize'])
for k,a in constants.items():
    raw = sec[107].data()[k:k+16]
    print('CONSTANT',k,hex(a))
    check('DATA',raw,raw,node[a:a+16])

for i,pc in pcs.items():
    raw = sec[i].data()
    body = code(pc)
    print('BODY',i,sec[i].name,hex(pc),hex(pc+len(body)))
    ins = list(md.disasm(body,pc))
    require(sum(x.size for x in ins)==len(body))
    starts = {x.address:x for x in ins}
    pred = bytearray(raw)
    for r in e['rels'][i].iter_relocations() if i in e['rels'] else ():
        s = e['symbol'](r)
        j,k,t = s['st_shndx'],r['r_offset'],r['r_info_type']
        require(pred[k:k+4]==bytes(4) and r['r_addend']==-4)
        if j==107:
            require(t==2)
            a = constants[s['st_value']]
        else:
            require(s['st_value']==0)
            a = {(4,458):pcs[458],(9,353):slot,(2,217):tables[217],(2,251):tables[251]}[t,j]
        pred[k:k+4] = pack('<i',a-pc-k-4)
        x, = [x for x in ins if x.address<=pc+k<x.address+x.size]
        print('FIELD',k,t,j,s['st_value'],hex(a),x.mnemonic,x.op_str)
    check('TEXT',raw,pred,body)
    e['frame'](i,pc)
    if i+2 not in tables:
        continue
    base = tables[i+2]
    src = sec[i+2].data()
    require(src==bytes(16))
    linked = bytearray()
    for r in e['rels'][i+2].iter_relocations():
        s = e['symbol'](r)
        k = len(linked)
        require((r['r_offset'],r['r_info_type'],s['st_shndx'],s['st_value'])==(k,2,i,0))
        dst = pc+r['r_addend']-k
        x = starts[dst]
        print('CASE',hex(base+k),k//4,r['r_addend'],hex(dst),x.bytes.hex(),x.mnemonic,x.op_str)
        linked += pack('<i',dst-base)
    check('TABLE',src,linked,node[base:base+16])
    require(linked[:4]!=linked[4:8] and linked[4:8]+linked[:4]+linked[8:]!=node[base:base+16])
    print('REJECT swapped cases 0 and 1')
    shift,jump,join = ((0x167ed44,0x167ed67,0x167ee07) if i==215 else
                       (0x167fdbb,0x167fdda,0x167fe0a))
    sequence = [x for x in ins if shift<=x.address<=jump]
    require(sequence[0].address==shift and sequence[-1].address==jump)
    require(body[shift-pc:shift-pc+6]==bytes.fromhex('c1e81d83e003'))
    require(sequence[2].address+sequence[2].size+sequence[2].disp==base)
    require([x.mnemonic for x in sequence[:5]]==['shr','and','lea','movsxd','add'])
    require(sequence[-1].bytes==bytes.fromhex('ffe0'))
    for x in sequence:
        print('DISPATCH',hex(x.address),x.bytes.hex(),x.mnemonic,x.op_str)
    for selector in range(4):
        k = selector*4
        dst = base+int.from_bytes(linked[k:k+4],'little',signed=True)
        first = starts[dst]
        second = starts[dst+first.size]
        mode = [0,1,2,int(i==215)][selector]
        require(first.bytes==bytes.fromhex(['31c0','89d0','0fb7c2'][mode]))
        if mode==2:
            require(second.bytes==bytes.fromhex('d1e8') and second.address+second.size==join)
        else:
            require(second.mnemonic=='jmp' and second.operands[0].imm==join)
        print('JOIN',selector,hex(dst),second.bytes.hex(),hex(join),['zero','edx','dx>>1'][mode])
print('PASS individual text, data and FDE byte mutations')
