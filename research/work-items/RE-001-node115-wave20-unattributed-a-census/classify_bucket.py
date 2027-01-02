#!/usr/bin/env python3
"""Lead-level family classification of the Wave-20 unattributed-a bucket (node #115 a6e2897c...).

Heuristics only (callee anchors from research/byte-windows.json labels, GOT __rust_dealloc slot,
.rodata references, indirect calls); these are leads, not attributions.  Needs the ignored bucket
list work/wave20/unattributed-a.json and the registry at a9158912b.  Run from the repository root:

  PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-001-node115-wave20-unattributed-a-census/classify_bucket.py [OUT.json]

OUT defaults to classification.json in this packet.
"""
import json,collections,bisect,sys,re
OUT=sys.argv[1] if len(sys.argv)>1 else 'research/work-items/RE-001-node115-wave20-unattributed-a-census/classification.json'
sys.path.insert(0,'research/work-items/RE-001-node115-wave20-unattributed-a-census')
import census as C
import capstone
from capstone import x86
data,text,loc,fde_by_start,bylen=C.load_target()
t_va,t_off=text['address'],text['offset']
from elf_index import sections
ro=next(s for s in sections(data) if s['name']=='.rodata')
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
bucket={int(f['start'],16):int(f['end'],16) for f in json.load(open('work/wave20/unattributed-a.json'))['fdes']}
doc=json.load(open('research/work-items/RE-001-node115-wave20-unattributed-a-census/windows.json'))
mine={r['start']:r for r in doc['records']}
rej={r[0]:r[4] for r in json.load(open('research/work-items/RE-001-node115-wave20-unattributed-a-census/rejections.json'))['rows']}
ws=[w for w in json.load(open('research/byte-windows.json'))['windows'] if w.get('target')=='node115']
ws.sort(key=lambda w:w['start']); st=[w['start'] for w in ws]
def crate_of(a):
    i=bisect.bisect_right(st,a)-1
    if i>=0 and ws[i]['start']<=a<ws[i]['end']:
        w=ws[i]; l=w.get('label') or ''
        m=re.search(r'(_ZN\S+|_R\S+)',l)
        if m:
            c=C.defining_ident(m.group(1))
            if c: return c
        if w.get('dependency') is None: return 'first-party:'+w['component']
        m=re.match(r'([A-Za-z0-9_\-]+)',l); return (m.group(1) if m else w['dependency']).replace('-','_')
    return None
DEALLOC=0x64df4a0; UNWIND=0x63f0a50
SERDE={'serde','serde_core','serde_json','rmp','rmp_serde','bincode','serde_bytes'}
ASYNC={'tokio','h2','hyper','futures_util','futures_channel','futures_core','tower','jsonrpsee','jsonrpsee_core','tokio_util','axum','reqwest','mio'}
def tmpl_family(sym):
    return C.family(sym)
fam=collections.Counter(); famb=collections.Counter()
for s,e in bucket.items():
    n=e-s
    if s in mine:
        k='A matched in this packet: '+C.family(mine[s]['source_symbol'])
    elif s in rej:
        k='B structural template match rejected by ambiguity gates: '+C.family(rej[s])
    elif n<32:
        k='C tiny thunk/accessor (<32 B)'
    else:
        body=data[t_off+s-t_va:t_off+e-t_va]
        crates=collections.Counter(); dealloc=False; strs=0; unwind=False; fmt=False; ind=0
        for ins in md.disasm(body,0):
            for op in ins.operands:
                if op.type==x86.X86_OP_MEM and op.mem.base==x86.X86_REG_RIP:
                    a=s+ins.address+ins.size+op.mem.disp
                    if a==DEALLOC: dealloc=True
                    if ro['address']<=a<ro['address']+ro['size']: strs+=1
            g=ins.groups
            if capstone.CS_GRP_CALL in g or capstone.CS_GRP_JUMP in g:
                op=ins.operands[0] if ins.operands else None
                if op is not None and op.type==x86.X86_OP_IMM:
                    a=op.imm
                    if 0<=a<len(body) and capstone.CS_GRP_JUMP in g: continue
                    a+=s
                    if a==UNWIND: unwind=True
                    if 0x167e000<=a<0x1690000: fmt=True
                    c=crate_of(a)
                    if c: crates[c]+=1
                elif op is not None and capstone.CS_GRP_CALL in g: ind+=1
        cs=set(crates)
        if cs&SERDE: k='D serde (de)serialization glue (calls serde/serde_json/rmp)'
        elif cs&ASYNC: k='E async runtime/net glue (calls tokio/hyper/h2/futures/jsonrpsee)'
        elif fmt: k='F fmt glue (calls core::fmt)'
        elif any(c.startswith('first-party:') for c in cs): k='G first-party callers/callees (calls registered first-party windows)'
        elif dealloc and strs==0 and not crates.keys()-{'alloc','core'}: k='H drop-glue / destructor-like (dealloc, no .rodata refs)'
        elif cs&{'alloc','core','std','hashbrown','indexmap'}: k='I collections/sysroot glue (calls alloc/core/std/hashbrown)'
        elif ind and not crates: k='J indirect-call shims (vtable/FnOnce-like)'
        else: k='K unclassified (no registered callee anchor)'
    fam[k]+=1; famb[k]+=n
tot=sum(famb.values())
rows=[{'family':k,'fdes':fam[k],'bytes':famb[k]} for k in sorted(fam)]
json.dump({'bucket_fdes':len(bucket),'bucket_bytes':tot,'families':rows},open(OUT,'w'),indent=1, sort_keys=True)
for r in rows: print(f"| {r['family']} | {r['fdes']:,} | {r['bytes']:,} |")
print(len(bucket),tot)
