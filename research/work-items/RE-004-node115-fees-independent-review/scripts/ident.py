"""Review: recompute every counted fees comparison from node bytes and recorded source bytes. Own code only.
Reads the registry JSON shards directly. Reports raw-equal, equal outside fields, field checks and target checks."""
import json,hashlib,glob,sys,struct,collections,pickle
from pathlib import Path
from elfown import *
from info import own,o
import capstone
from capstone.x86 import *
E=Elf(); PR=Path('work/pr')
def path(p):
    q=PR/p
    return q if q.exists() else Path(p)
docs=[json.load(open('research/byte-windows.json'))]
sh=docs[0].get('shards') or docs[0].get('includes')
for f in sorted(glob.glob('research/byte-windows/*.json')): docs.append(json.load(open(path(f))))
W={}
for d in docs:
    for w in d.get('windows',[]):
        if w.get('component')=='fees' and w.get('target')=='node115' and not w.get('dependency'): W[w['id']]=w
F={f[0]:f for f in E.fdes()}
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64); md.detail=True
def ptr(doc,p):
    for k in p: doc=doc[k]
    return doc
cache={}
def load(p):
    if p not in cache: cache[p]=json.load(open(path(p)))
    return cache[p]
res=[]; keys=collections.Counter()
for w in sorted(W.values(),key=lambda w:w['start']):
    r=dict(id=w['id'],start=hex(w['start']),size=w['end']-w['start'],mode=w.get('comparison_mode')); res.append(r); bad=r['bad']=[]
    t=E.rd(w['start'],w['end']-w['start']); f=F.get(w['start'])
    if not f or f[1]!=w['end']: bad.append('extent is not one FDE')
    if hashlib.sha256(t).hexdigest()!=w['target_body_sha256']: bad.append('target sha')
    s=w['source']; raw=path(s['path']).read_bytes() if Path(s['path']).exists() or path(s['path']).exists() else None
    if raw is None: bad.append('source file missing'); continue
    if s.get('encoding')!='binary':
        r['enc']=s.get('encoding')
        if s.get('encoding')=='hex': raw=bytes.fromhex(raw.decode().strip()) if not s.get('pointer') else bytes.fromhex(ptr(load(s['path']),s['pointer']))
        else:
            try: raw=bytes.fromhex(ptr(load(s['path']),s['pointer']))
            except Exception as x: bad.append('source encoding '+str(s.get('encoding'))+repr(x)); continue
    b=raw[s.get('offset',0):s.get('offset',0)+s.get('length',w['end']-w['start'])]
    if hashlib.sha256(b).hexdigest()!=s['body_sha256']: bad.append('source sha')
    r['packet']=s['path'].split('/')[2] if s['path'].startswith('research/work-items') else s['path']
    r['source_kind']=w.get('source_kind')
    if w.get('comparison_mode') or len(b)!=len(t): r['verdict']='NOT EQUAL LENGTH'; r['src_size']=len(b); continue
    rel=ptr(load(w['relocations']['path']),w['relocations'].get('pointer',[])) if isinstance(w.get('relocations'),dict) else (w.get('relocations') or [])
    fields=[]
    for x in rel:
        for k in x: keys[k]+=1
        off=next((x[k] for k in('offset','off','at','field_offset') if k in x),None)
        ty=x.get('type') or x.get('kind') or x.get('reloc_type'); n=x.get('size') or x.get('length') or x.get('width') or (8 if '64' in str(ty) and 'PC' not in str(ty) else 4)
        fields.append((off if isinstance(off,int) else int(str(off),0) if off is not None else None,n,str(ty),x))
    r['fields']=len(fields); r['raw_equal']=t==b
    mask=set()
    for off,n,ty,x in fields:
        if off is None: bad.append('field without offset '+json.dumps(x)[:100]); continue
        if off>=w['start']: off-=w['start']
        mask|=set(range(off,off+n))
    b=bytearray(b); r['tls_relax']=0
    for off,n,ty,x in fields:
        # own model of the linker's IE->LE rewrite: 4x 8b /r [rip] -> 4x c7 /0 imm32
        if ty in('22','R_X86_64_GOTTPOFF') and off is not None:
            q=off-3
            if b[q+1]==0x8b and b[q+2]&0xc7==5 and t[q+1]==0xc7:
                reg=(b[q+2]>>3)&7; b[q]=0x48|((b[q]>>2)&1); b[q+1]=0xc7; b[q+2]=0xc0|reg; r['tls_relax']+=1
                r.setdefault('tls',[]).append((x.get('tls_offset'),struct.unpack_from('<i',t,off)[0]))
            elif b[q+1]==0x03 and b[q+2]&0xc7==5 and t[q+1]==0x8d:
                reg=(b[q+2]>>3)&7; rx=(b[q]>>2)&1; b[q]=0x48|(rx<<2)|rx; b[q+1]=0x8d; b[q+2]=0x80|(reg<<3)|reg; r['tls_relax']+=1
                r.setdefault('tls',[]).append((x.get('tls_offset'),struct.unpack_from('<i',t,off)[0]))
    b=bytes(b)
    diff=[i for i in range(len(t)) if t[i]!=b[i]]; out=[i for i in diff if i not in mask]
    r['diff_bytes']=len(diff); r['diff_outside']=len(out); r['masked']=len(mask); r['verdict']='raw' if t==b else 'reloc-equal' if not out else 'DIFFERS'
    # decode the node body; list its genuine relocatable 4-byte fields: rel32 of call/jmp leaving the body, rip disp32
    gen={}; end=0; tlsoff={(f[0]-w['start'] if f[0]>=w['start'] else f[0]) for f in fields if f[2] in('22','R_X86_64_GOTTPOFF')}
    for i in md.disasm(t,w['start']):
        end=i.address+i.size-w['start']
        a=i.address-w['start']
        if i.group(capstone.CS_GRP_CALL) or i.group(capstone.CS_GRP_JUMP):
            op=i.operands[0]
            if op.type==X86_OP_IMM:
                if not w['start']<=op.imm<w['end'] or i.group(capstone.CS_GRP_CALL): gen[a+i.imm_offset]=(4,'branch',op.imm,i.address)
                continue
        for op in i.operands:
            if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP: gen[a+i.disp_offset]=(4,'rip',i.address+i.size+op.mem.disp,i.address)
            if op.type==X86_OP_IMM and i.mnemonic=='mov' and i.imm_size==4 and op.imm<0 and a+i.imm_offset in {(f[0]-w['start'] if f[0]>=w['start'] else f[0]) for f in fields if f[2] in('22','R_X86_64_GOTTPOFF')}: gen[a+i.imm_offset]=(4,'tls',op.imm,i.address)
            if op.type==X86_OP_MEM and op.mem.segment==X86_REG_FS and op.mem.base==0 and op.mem.disp: gen[a+i.disp_offset]=(4,'tls',op.mem.disp,i.address)
            if i.mnemonic=='lea' and op.type==X86_OP_MEM and a+i.disp_offset in tlsoff: gen[a+i.disp_offset]=(4,'tls',op.mem.disp,i.address)
    r['decoded']=end==len(t)
    offs={ (off-w['start'] if off>=w['start'] else off) for off,n,ty,x in fields if off is not None}
    r['not_a_field']=[(hex(x)) for x in sorted(offs-set(gen))]
    r['unmasked_genuine']=len(set(gen)-offs)
    r['targets']=[(x,)+gen[x][1:3] for x in sorted(offs&set(gen))]; r['unmasked']=[(x,)+gen[x][1:3] for x in sorted(set(gen)-offs)]; r['recs']=[f[3] for f in fields]
json.dump(res,open('work/r/ident.json','w'),default=str)
print(len(res),collections.Counter(r.get('verdict') for r in res),'bytes',sum(r['size'] for r in res))
print('raw',sum(r['size'] for r in res if r.get('verdict')=='raw'),'masked bytes',sum(r.get('masked',0) for r in res),'differing',sum(r.get('diff_bytes',0) for r in res))
print('fields',sum(r.get('fields',0) for r in res),'keys',keys.most_common(60))
for r in res:
    if r['bad'] or r.get('verdict') not in('raw','reloc-equal') or r.get('not_a_field') or r.get('decoded') is False: print(r['id'],r['start'],r['size'],r.get('verdict'),r['bad'],'nonfield',r.get('not_a_field',[])[:8],'dec',r.get('decoded'))
