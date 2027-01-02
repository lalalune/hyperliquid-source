"""Static #115 HIP-3 annotation paths and iterator comparisons, RE-001 #3929."""
from collections import deque
import io
import json
from pathlib import Path
import re
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items')
PACKET = 'research/work-items/RE-001-node115-l1-annotation-iter'
PREFIX = 'node115-l1-annotation-iter-'
sys.path.insert(0,str(BASE/'RE-010-node115-exchange-three-bodies'))
import verify as v
from fde_extents import eh_frame_records

ROOT,PROCESS,COLLECT,FOLD = 0x3be2390,0x3d5c180,0x3d5ccf0,0x3d3ae00
SLOT = 0x64e7c70
DISPATCH = {
    0x2c47660:(0x29467e0,0x60a848,0x2c4b22e),
    0x55aca20:(0x52562e0,0x926ca8,0x55b060c),
    0x55b2720:(0x52563e0,0x92733c,0x55b630c),
}
WRAPPERS = {0x2c543a0,0x55c61c0,0x55c6310}
md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail = True


def read(im,a,n):
    off = im.offset(a)
    return im.blob[off:off+n]


def decode(body,a):
    ins = list(md.disasm(body,a))
    if not (sum(x.size for x in ins)==len(body)):
        raise AssertionError()
    return {x.address:x for x in ins}


def slot(x):
    if not ('rip' in x.op_str and x.disp_size==4):
        raise AssertionError()
    return x.address+x.size+x.disp


def path(ins,start,goal):
    """Intraprocedural reachability, calls return, indirect jumps terminate."""
    seen = {start:None}
    todo = deque([start])
    while todo:
        a = todo.popleft()
        if a==goal:
            chain = []
            while a is not None:
                chain.append(a)
                a = seen[a]
            return chain[::-1]
        x = ins[a]
        nxt = [] if x.mnemonic in ('jmp','ret','ud2','int3') else [a+x.size]
        if x.mnemonic.startswith('j') and x.operands[0].type==capstone.CS_OP_IMM:
            nxt.append(x.operands[0].imm)
        for b in nxt:
            if b in ins and b not in seen:
                todo.append(b)
                seen[b] = a
    return []


def routes(im,rel):
    expected = {**{a:SLOT for a in WRAPPERS|set(DISPATCH)},ROOT:PROCESS,PROCESS:COLLECT,COLLECT:FOLD}
    if not ({k:x for k,x in rel.items() if x in expected.values() or x==ROOT}=={SLOT:ROOT}):
        raise AssertionError()
    text_va,text = im.text_bytes()
    calls = {}
    for m in re.finditer(rb'(?=[\xe8\xe9]|\xff[\x15\x25])',text[:-4]):
        i = m.start()
        direct = text[i]!=255
        j = i+(1 if direct else 2)
        if j+4>len(text):
            continue
        dest = text_va+j+4+struct.unpack_from('<i',text,j)[0]
        if dest not in ({ROOT,PROCESS,COLLECT,FOLD} if direct else {SLOT}):
            continue
        site = text_va+i
        a,b = im.fde(site)
        body = read(im,a,b-a)
        ins = decode(body,a)
        x = ins[site]
        if not (a not in calls and expected[a]==dest and x.mnemonic=='call'):
            raise AssertionError()
        if not ((x.operands[0].imm if direct else slot(x))==dest):
            raise AssertionError()
        y = ins[site+x.size]
        if not direct:
            offset = '' if a in WRAPPERS else ' + 0xf0'
            if not (y.mnemonic=='cmp' and y.op_str==f'dword ptr [rsp{offset}], 1'):
                raise AssertionError()
            if not (ins[y.address+y.size].mnemonic=='jne'):
                raise AssertionError()
        rec = dict(start=a,end=b,sha256=v.digest(body),site=site,operand=dest,
                   sequence=read(im,site,16).hex())
        calls[a] = rec
        if a not in DISPATCH:
            continue
        parent,table,goal = DISPATCH[a]
        if not (goal==site):
            raise AssertionError()
        pend = im.exact_fde(parent)[1]
        pbody = read(im,parent,pend-parent)
        upstream = [x.address for x in decode(pbody,parent).values()
                    if x.mnemonic=='call' and x.op_str==hex(a)]
        if not (len(upstream)==1):
            raise AssertionError()
        leas = [x for x in ins.values() if x.mnemonic=='lea' and 'rip' in x.op_str and slot(x)==table]
        seq = list(ins.values())
        if not (len(leas)==2):
            raise AssertionError()
        for lea in leas:
            k = seq.index(lea)
            if not (seq[k-1].op_str=='eax, byte ptr [r10]'):
                raise AssertionError()
            if not ([x.mnemonic for x in seq[k-1:k+4]]==['movzx','lea','movsxd','add','jmp']):
                raise AssertionError()
            if not ([x.op_str for x in seq[k+1:k+4]]==['rax, dword ptr [rcx + rax*4]','rax, rcx','rax']):
                raise AssertionError()
        raw = read(im,table,72)
        targets = [table+x for x in struct.unpack('<18i',raw)]
        if not (set(targets)<=ins.keys()):
            raise AssertionError()
        paths = [path(ins,t,site) for t in targets]
        if not ([i for i,p in enumerate(paths) if p]==[15] and len(paths[15])==58):
            raise AssertionError()
        slots = [slot(ins[j]) for j in paths[15] if ins[j].mnemonic=='call']
        if not (slots==[0x64e7c60,0x64e69b8,SLOT]):
            raise AssertionError()
        if not ([rel[x] for x in slots]==[0x446aef0,0x421a8b0,ROOT]):
            raise AssertionError()
        rec.update(parent=parent,parent_end=pend,parent_sha256=v.digest(pbody),upstream=upstream,
                   table=table,entries=raw.hex(),table_leas=[x.address for x in leas],arms=targets,
                   reach=list(map(len,paths)),path=paths[15],slots=slots,
                   instructions=[bytes(ins[j].bytes).hex() for j in paths[15]])
        print('arm 15',hex(parent),hex(a),b-a,hex(table),hex(targets[15]),len(paths[15]),hex(site))
    if not (calls.keys()==expected.keys()):
        raise AssertionError()
    print('incoming',len(calls),'slot',hex(SLOT),hex(rel[SLOT]))
    return list(calls.values())


def unwind(im,objects,rel):
    row, = [r for r in eh_frame_records(im.blob)[1] if r['start']==PROCESS]
    elf,sym = [(e,s) for e in (ELFFile(io.BytesIO(o)) for o in objects)
               for s in e.get_section_by_name('.symtab').iter_symbols()
               if s['st_info']['type']=='STT_FUNC' and 'try_process' in s.name][0]
    if not (sym['st_size']==339 and sym['st_value']==0):
        raise AssertionError()
    tab = elf.get_section_by_name('.symtab')
    data = elf.get_section_by_name('.eh_frame').data()
    fields = {}
    for r in elf.get_section_by_name('.rela.eh_frame').iter_relocations():
        s = tab.get_symbol(r['r_info_sym'])
        if not ((r['r_info_type'],r['r_addend'])==(2,0)):
            raise AssertionError()
        fields[r['r_offset']] = s.name or elf.get_section(s['st_shndx']).name
    start, = [i-8 for i,n in fields.items() if n=='.text.'+sym.name]
    size,back,pc,length = struct.unpack_from('<4I',data,start)
    if not ((size,pc,length)==(72,0,339)):
        raise AssertionError()
    base = start+4-back
    if not (fields[base+19]=='DW.ref.rust_eh_personality'):
        raise AssertionError()
    if not (fields[start+17]=='.gcc_except_table.'+sym.name):
        raise AssertionError()
    lsda = elf.get_section_by_name(fields[start+17]).data()
    if not (len(lsda)==32 and lsda==read(im,row['lsda'],32)):
        raise AssertionError()
    cie,fde = row['cie'],row['fde']
    c,f = bytearray(data[base:base+32]),bytearray(data[start:start+76])
    result = dict(row,lsda_bytes=lsda.hex(),object_cie=c.hex(),object_fde=f.hex())
    if not (rel[0x64efa28]==0x5cad7b0):
        raise AssertionError()
    struct.pack_into('<i',c,19,0x64efa28-cie-19)
    struct.pack_into('<Ii',f,4,fde+4-cie,PROCESS-fde-8)
    struct.pack_into('<i',f,17,row['lsda']-fde-17)
    if not (c==read(im,cie,32) and f==read(im,fde,76)):
        raise AssertionError()
    print('placed CIE FDE and raw LSDA',hex(cie),hex(fde),hex(row['lsda']))
    return dict(result,placed_cie=c.hex(),placed_fde=f.hex())


def main(left,right):
    if not (left.resolve()!=right.resolve()):
        raise AssertionError()
    im = v.load_image(expected=v.TARGET)
    rel = im.relative()
    print(v.TARGET)
    incoming = routes(im,rel)
    drop = (9,-4,0x64df4a0,0x635de30,'_rjem_sdallocx')
    fields = {
        PROCESS:{76:(4,-4,COLLECT,None,'from_iter_in_place'),204:drop,279:drop,
                 321:(4,-4,0x3d57b80,None,'drop_in_place$LT$names..Error'),
                 329:(4,-4,0x63f0a50,None,'_Unwind_Resume'),
                 335:(9,-4,0x64df4c0,0x1680cab,'panic_in_cleanup')},
        0x3d5bad0:{50:drop},0x3d57ac0:{57:drop,127:drop},
    }
    markers = {ROOT:'8validate17h',PROCESS:'try_process',COLLECT:'from_iter_in_place',
               FOLD:'_ZN103_$LT$alloc..vec..into_iter..IntoIter',
               0x3d5bad0:'88drop_in_place',0x3d57ac0:'_ZN86_$LT$alloc..vec..into_iter'}
    owners = ['exchange','rust-core','rust-alloc','rust-alloc','rust-core','rust-alloc']

    def objects(sub=''):
        def files(root):
            return [p.read_bytes() for p in sorted((root/sub).glob('names.*.o'))]
        data = files(left)
        if not (len(data)==4 and data==files(right)):
            raise AssertionError()
        return data

    objs = objects()
    records = []
    for (a,marker),owner in zip(markers.items(),owners,strict=True):
        raw,ops = v.function(objs,marker)
        base_raw = raw
        if a==0x3d5bad0:
            if not (len(ops)==1 and ops[0][0]==46):
                raise AssertionError()
            raw,ops = v.function(objects('reuse'),marker)
        b = im.exact_fde(a)[1]
        linked = read(im,a,b-a)
        ins = decode(linked,a)
        record = dict(start=a,end=b,owner=owner,marker=marker,body=raw.hex(),
                      source_body_sha256=v.digest(raw),target_body_sha256=v.digest(linked),
                      target=linked.hex(),object_fields=[x[:4] for x in ops])
        if a==0x3d5bad0:
            record.update(single_user=base_raw.hex(),build='reuse')
            count = sum(x==y for x,y in zip(base_raw,linked,strict=True))
            if not (count==35):
                raise AssertionError()
            print('single-use cleanup raw',count,len(base_raw))
        records.append(record)
        refs = {}
        for x in ins.values():
            if 'rip' in x.op_str:
                refs[x.address-a+x.disp_offset] = slot(x)
            elif x.mnemonic=='call' and x.operands[0].type==capstone.CS_OP_IMM:
                refs[x.address-a+x.imm_offset] = x.operands[0].imm
        record['references'] = refs
        if a not in fields:
            if not ((len(raw),len(linked))=={ROOT:(1301,1295),COLLECT:(418,414),FOLD:(607,331)}[a]):
                raise AssertionError()
            marker = {ROOT:'try_process',COLLECT:'try_fold',FOLD:'InPlaceDrop'}[a]
            if not (sum(marker in o[3] for o in ops)==1):
                raise AssertionError()
            if not ({ROOT:PROCESS,COLLECT:FOLD,FOLD:0x3d5bad0}[a] in refs.values()):
                raise AssertionError()
            record['comparison'] = 'extent'
            print('extent mismatch',hex(a),len(raw),len(linked))
            continue
        if not (refs=={i:f[2] for i,f in fields[a].items()}):
            raise AssertionError()
        v.BODIES[a] = a,b,marker,fields[a]
        bindings,masks,metrics = v.bind(a,raw,ops,linked,im,rel)
        controls = v.controls(a,raw,ops,linked,im,rel)
        for bad in (raw[:-1],raw+b'\0'):
            if not (v.rejected(a,bad,ops,linked,im,rel)=='extent'):
                raise AssertionError()
        placed = bytearray(raw)
        for i,dest in refs.items():
            if not (raw[i:i+4]==bytes(4)):
                raise AssertionError()
            struct.pack_into('<i',placed,i,dest-a-i-4)
        if not (placed==linked):
            raise AssertionError()
        print('qualified',hex(a),len(raw),metrics['raw_equal_bytes'],
              metrics['equal_non_relocation_bytes'],controls)
        record.update(comparison=metrics,bindings=bindings,relocations=masks,
                      controls=controls,placed=placed.hex())
        if a==PROCESS:
            record['frame'] = unwind(im,objs,rel)
            record['source_offset'] = 0

    edges = []
    for limit,site,imm,branch in [(15,0x3be23e3,16,'jae'),(400,0x3be23f7,401,'jb'),
                                  (9,0x3be2524,10,'jb'),(2,0x3be25d0,3,'jb'),
                                  (10,0x3d3ae37,10,'jbe'),(10,0x3d3aecf,11,'jb')]:
        a = FOLD if limit==10 else ROOT
        r = next(row for row in records if row['start']==a)
        ins = decode(bytes.fromhex(r['target']),a)
        x = ins[site]
        if not (x.mnemonic=='cmp' and x.operands[1].imm==imm and ins[site+x.size].mnemonic==branch):
            raise AssertionError()
        alt,ops = v.function(objects(f'edge{limit}'),markers[a])
        raw = bytes.fromhex(r['body'])
        diff = [i for i,(u,w) in enumerate(zip(raw,alt,strict=True)) if u!=w]
        if not (diff=={15:[74,464],400:[105,414],9:[519],2:[529],10:[56]}[limit]):
            raise AssertionError()
        if not (all(raw[i]==alt[i]+1 for i in diff)):
            raise AssertionError()
        print('limit',limit,hex(site),branch,'probe changes',diff)
        edges.append(dict(limit=limit,site=site,imm=imm,branch=branch,
                          alternative=v.digest(alt),changes=[[i,raw[i],alt[i]] for i in diff]))
    rec = records[1]
    evidence = PACKET+'/windows.json'
    window = dict(id=PREFIX+'3d5c180',component='foundation',dependency='rust-core',target='node115',
        label='core::iter::adapters::try_process over HIP-3 annotation keywords (0x3d5c180)',
        start=PROCESS,end=rec['end'],target_body_sha256=rec['target_body_sha256'],
        boundary_basis='Complete FDE, direct call from annotation validation, placed CIE/FDE and raw LSDA',
        source_kind='Rust 1.95.0 iterator collection with layout stand-ins, callees partial',
        source=dict(path=PACKET+'/bodies.bin',offset=0,length=339,encoding='binary',
                    body_sha256=rec['source_body_sha256']),
        evidence=evidence,relocations=dict(path=evidence,pointer=['records',1,'relocations']))
    doc = dict(target=dict(path='artifacts/node/115/hl-node',sha256=v.TARGET),windows=[window],
               calls=incoming,records=records,controls=edges,objects=list(map(v.digest,objs)))
    for name,data in [('windows.json',(json.dumps(doc,indent=1)+'\n').encode()),
                      ('bodies.bin',bytes.fromhex(rec['body']))]:
        f = HERE/name
        if '--write' in sys.argv:
            f.write_bytes(data)
        if not (f.read_bytes()==data):
            raise AssertionError()
        print(name,v.digest(data))


if __name__=='__main__':
    main(*map(Path,sys.argv[1:3]))
    if '--register' in sys.argv:
        if not (HERE==Path(PACKET).resolve()):
            raise AssertionError()
        sys.path.insert(0,str(BASE/'RE-006-node115-orderbook-fde-rebuild'))
        import register as reg
        reg.PACKET,reg.PREFIX = PACKET,PREFIX
        reg.DEFAULT_SHARD = 'research/byte-windows/dep-rust-core-01.json'
        reg.PINNED = ('README.md','check.py','names.rs','build.sh','windows.json','bodies.bin')
        reg.main()
