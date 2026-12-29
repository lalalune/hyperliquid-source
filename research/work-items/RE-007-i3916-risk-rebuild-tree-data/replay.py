"""Offline compiler/data relocation closure; no captured code execution. MIT."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import require, compare
from elf_index import sections
from fde_extents import eh_frame_records
PRIOR = ROOT / 'research/work-items/RE-007-i3916-risk-rebuild-range-abi/verify.py'
spec = importlib.util.spec_from_file_location('prior', PRIOR)
p = importlib.util.module_from_spec(spec); spec.loader.exec_module(p)
START, END = 0x35c14a0, 0x35c1a35
SHA = p.SHA

def digest(b): return hashlib.sha256(b).hexdigest()
def build():
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        units = list(p.c.objects(tmp))
    rows, secs, names, sym = next((r,s,n,v) for r,s,n in units for v in n.values()
        if v[3]=='FUNC' and '30find_leaf_edges_spanning_range17h' in v[-1])
    text = rows[int(sym[6])]['name']
    def rels(name):
        return [dict(offset=o,kind=k & 0xffffffff,addend=a,symbol=names[k>>32][-1])
                for o,k,a in p.c.relocations(secs.get('.rela'+name,b''))]
    fields = rels(text)
    table, = {f['symbol'] for f in fields if f['symbol'].startswith('.rodata._ZN')}
    selected = {text,table} | {f['symbol'] for f in fields if f['kind']==2}
    for name in list(selected):
        selected.update(f['symbol'] for f in rels(name) if f['symbol'] in secs)
    data = {n:secs[n] for n in sorted(selected)}
    rs = {n:rels(n) for n in sorted(selected)}
    pc, = [o for o,k,a in p.c.relocations(secs['.rela.eh_frame'])
           if names[k>>32][-1]==text and a==0 and k & 0xffffffff==2]
    require(int(sym[1],16)==0 and int(sym[2])==len(data[text])==END-START,
            'complete compiler symbol')
    require(struct.unpack_from('<I',secs['.eh_frame'],pc+4)[0]==END-START,'compiler FDE')
    return text,table,data,rs

def apply(raw, fields, base, bindings):
    out=bytearray(raw)
    used=set()
    for f in fields:
        o=f['offset']; width=8 if f['kind']==1 else 4
        require(f['kind'] in (1,2,9) and 0<=o<=len(raw)-width,'relocation type/extent')
        require(not used.intersection(range(o,o+width)),'overlapping relocation')
        used.update(range(o,o+width))
        require(raw[o:o+width]==bytes(width),'compiler RELA field not zero')
        value=bindings[f['symbol']]+f['addend']
        if f['kind']!=1:value-=base+o
        struct.pack_into('<Q' if width==8 else '<i',out,o,value)
    return bytes(out)

def check_table(raw, rels, base, text, boundaries, actual):
    require(len(raw)==64 and len(rels)==16,'four full tables')
    require([f['offset'] for f in rels]==list(range(0,64,4)),'table entry coverage')
    edges=[]
    for f in rels:
        require(f['kind']==2 and f['symbol']==text,'table target section')
        # Entry relocations subtract their own P; runtime adds the table's base.
        edge=f['addend']-f['offset']+(f['offset']//16)*16
        require(edge in boundaries,'table target instruction boundary')
        edges.append(edge)
    linked=apply(raw,rels,base,{text:START})
    require(linked==actual,'jump-table relocation mismatch')
    return linked,edges

def measure():
    image=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    require(digest(image)==SHA,'target digest')
    ss=sections(image); fdes={f['start']:f for f in eh_frame_records(image)[1]}
    require(fdes[START]['end']==END,'target FDE')
    def at(va,n):
        s,=[s for s in ss if s['address'] and s['type']!=8 and s['address']<=va and va+n<=s['address']+s['size']]
        off=s['offset']+va-s['address']; return image[off:off+n]
    text,table,data,rs=build();require((text,table,data,rs)==build(),'two compiler builds')
    source=data[text]; instructions=p.decode(source)
    boundaries={i.address for i in instructions}
    require(len(rs[text])==18,'code relocation count')
    ro=next(s for s in ss if s['name']=='.rodata');robytes=at(ro['address'],ro['size'])
    dynsec=next(s for s in ss if s['name']=='.rela.dyn')
    dyn={a:v for a,k,v in p.c.relocations(at(dynsec['address'],dynsec['size'])) if k==8}
    # Find the complete compiler-derived table in rodata, without reading the
    # scored function's displacement operands. No address is copied into code.
    candidates=[]
    for o in range(0,len(robytes)-64+1,4):
        base=ro['address']+o
        if struct.unpack_from('<i',robytes,o)[0] != START+rs[table][0]['addend']-base:continue
        try: check_table(data[table],rs[table],base,text,boundaries,robytes[o:o+64])
        except ValueError:continue
        candidates.append(base)
    require(len(candidates)==1,'unique complete jump table')
    table_base=candidates[0];bindings={table:table_base};records=[];locations=[]
    linked_table,edges=check_table(data[table],rs[table],table_base,text,boundaries,at(table_base,64))
    for name in sorted({f['symbol'] for f in rs[text] if f['kind']==2}-{table}):
        raw=data[name]
        if not rs[name]:
            positions=[];o=robytes.find(raw)
            while o>=0:positions.append(ro['address']+o);o=robytes.find(raw,o+1)
            require(len(positions)==3,'preserve three duplicate messages')
            records.append(dict(kind='message',symbol=name,candidates=positions,hex=raw.hex()))
        else:
            f,=rs[name];require(f['kind']==1 and f['offset']==0,'Location path relocation')
            n,line,column=struct.unpack_from('<QII',raw,8)
            path=data[f['symbol']][f['addend']:f['addend']+n]
            require(path.endswith(b'library/alloc/src/collections/btree/search.rs'),'source Location path')
            found=[]
            for va,pathva in dyn.items():
                try:
                    if at(va,24)==raw and at(pathva,n)==path:found.append(va)
                except ValueError:pass
            require(len(found)==3,'preserve three duplicate Locations')
            locations.append(dict(symbol=name,path=path.decode(),line=line,column=column,candidates=sorted(found),raw_hex=raw.hex()))
    # Disjoint, already attributed risk helper: independently decode its FDE.
    wstart,wend=0x3ebd810,0x3ebda3a
    require(fdes[wstart]['end']==wend,'panic witness FDE')
    witness=[]
    for i in p.decode(at(wstart,wend-wstart),wstart):
        if i.mnemonic=='call' and i.op_str.startswith('qword ptr [rip'):
            slot=i.address+i.size+i.disp
            if slot in dyn and dyn[slot]==0x1680e80:
                witness.append(dict(pc=i.address,hex=i.bytes.hex(),slot=slot,destination=dyn[slot]))
    require(len(witness)==1,'disjoint panic_fmt slot')
    panic,={f['symbol'] for f in rs[text] if f['kind']==9}
    require('panicking9panic_fmt' in panic,'compiler panic role')
    bindings[panic]=witness[0]['slot']
    require(0x1680e80 in fdes,'panic target FDE')
    # Freeze independently derived bindings before reading the scored body.
    target=at(START,END-START)
    uncertain=[]
    for loc in locations+records:
        f,=[f for f in rs[text] if f['symbol']==loc['symbol']]
        o=f['offset']; observed=START+o+4+struct.unpack_from('<i',target,o)[0]
        require(observed in loc['candidates'],'observed Location belongs to candidate set')
        loc['observed_address']=observed
        bindings[loc['symbol']]=observed
        uncertain.extend(range(o,o+4))
    placed=apply(source,rs[text],START,bindings)
    require(placed==target,'placed complete body')
    conservative=bytearray(placed)
    for o in uncertain:conservative[o]=source[o]
    safe_equal=sum(a==b for a,b in zip(conservative,target))
    require(safe_equal==1413,'independent placement equality')
    fields=[dict(f,width=4) for f in rs[text]]
    original=compare(source,target,fields)
    # Undo only compiler-described fields; this must recover the whole object.
    restored=bytearray(placed)
    for f in fields:restored[f['offset']:f['offset']+4]=bytes(4)
    require(bytes(restored)==source,'inverse relocation')
    controls=[]
    def reject(label,fn):
        try:fn()
        except (ValueError,KeyError,struct.error):controls.append(label)
        else:raise ValueError('accepted corruption '+label)
    for f in rs[table]:
        bad=bytearray(linked_table);bad[f['offset']]^=1
        reject('table entry '+str(f['offset']//4),lambda b=bytes(bad):check_table(data[table],rs[table],table_base,text,boundaries,b))
    for index,f in enumerate(rs[text]):
        changed=[dict(r) for r in rs[text]];changed[index]['addend']+=1
        reject('relocation at '+str(f['offset']),lambda r=changed:require(apply(source,r,START,bindings)==target,'relocation drift'))
    for loc in locations+records:
        for alt in set(loc['candidates'])-{loc['observed_address']}:
            b=dict(bindings);b[loc['symbol']]=alt
            reject('duplicate data '+hex(alt),lambda b=b:require(apply(source,rs[text],START,b)==target,'duplicate does not match'))
    for label,b in [('truncated',source[:-1]),('opcode',bytes([source[0]^1])+source[1:])]:
        reject(label,lambda b=b:require(apply(b,rs[text],START,bindings)==target,'body corruption'))
    for label,change in [('out-of-body edge',{'addend':END-START}),('wrong section',{'symbol':table}),('wrong type',{'kind':9}),('duplicate offset',{'offset':4})]:
        changed=[dict(f) for f in rs[table]];changed[0].update(change)
        reject(label,lambda r=changed:check_table(data[table],r,table_base,text,boundaries,linked_table))
    reject('short table',lambda:check_table(data[table][:-1],rs[table],table_base,text,boundaries,linked_table))
    reject('missing table relocation',lambda:check_table(data[table],rs[table][:-1],table_base,text,boundaries,linked_table))
    reject('shifted table',lambda:check_table(data[table],rs[table],table_base+4,text,boundaries,linked_table))
    direct_edges=[]
    for i in instructions:
        if i.mnemonic.startswith('j') and i.operands[0].type==p.capstone.CS_OP_IMM:
            require(i.operands[0].imm in boundaries,'direct CFG target')
            direct_edges.append([i.address,i.operands[0].imm])
    require(fdes[0x3cd80d0]['end']==0x3cd8292,'range wrapper FDE')
    caller,=[i for i in p.decode(at(0x3cd80d0,450),0x3cd80d0) if i.address==0x3cd8166]
    require(caller.mnemonic=='call' and caller.operands[0].imm==START,'range wrapper xref')
    relocation_rows=[]
    for f in fields:
        o=f['offset'];i,=[i for i in instructions if i.address<=o and o+4<=i.address+i.size]
        require(i.disp_offset+ i.address==o and i.disp_size==4,'whole displacement field')
        relocation_rows.append(dict(f,instruction_offset=i.address,source_hex=i.bytes.hex(),target_hex=target[i.address:i.address+i.size].hex(),binding=bindings[f['symbol']]))
    return placed,dict(target_sha256=SHA,target_fde=fdes[START],compiler=subprocess.check_output(['rustc','+1.95.0','-Vv'],text=True),
        capstone=p.capstone.__version__,build=p.c.BUILD,
        input_hashes={str(q.relative_to(ROOT)):digest(q.read_bytes()) for q in [PRIOR,p.PRIOR,ROOT/p.c.BUILD[-1],ROOT/'src/clearinghouse/src/margin_tiers.rs']},
        caller=dict(fde=fdes[0x3cd80d0],pc=caller.address,hex=caller.bytes.hex()),direct_cfg_edges=direct_edges,
        source_symbol=text[6:],source_sha256=digest(source),target_body_sha256=digest(target),source_length=len(source),
        original_comparison=original,independent_placed_equal=safe_equal,observed_placed_equal=len(placed),
        unresolved_independent_offsets=uncertain,relocations=relocation_rows,
        table=dict(address=table_base,length=64,source_hex=data[table].hex(),linked_hex=linked_table.hex(),relocations=rs[table],edge_offsets=edges),
        messages=records,locations=locations,panic_witness=dict(fde=fdes[wstart],calls=witness,target_fde=fdes[0x1680e80]),
        negative_controls=controls)

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('--write',action='store_true');args=ap.parse_args()
    (ROOT/'work').mkdir(exist_ok=True)
    placed,record=measure()
    for name,content in [('comparison.json',json.dumps(record,indent=2)+'\n'),('placed.hex',placed.hex()+'\n')]:
        if args.write:(HERE/name).write_text(content, encoding="utf-8")
        require((HERE/name).read_text(encoding="utf-8")==content,name+' drift')
    print('PASS: 1413/1429 independently placed bytes; 1429/1429 with four observed data bindings; 64/64 jump-table bytes')
    print('PASS: two builds, inverse relocation,',len(record['negative_controls']),'rejected corruption controls; static-only')
