"""RE-010 #3920. Place two Hip3Deployer branches from witnesses outside the four bodies."""
import io
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys
import tempfile

ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
ITEMS = ROOT / 'research/work-items'
PAIR = ITEMS / 'RE-001-node115-deployer-pair'
HIGH = runpy.run_path(str(ITEMS / 'RE-010-dex-hip3-visitor/census.py'))
fields = HIGH['fields']
WINDOW_PREFIX = 'node115-dex-deployer-edges-'
# Batch, Hip3Schema VA and call, OutcomeDeployer map VA and call, nearby
# collection reader, and the two expected starts. No shim/helper operands.
PATHS = [
    (12, 0x339a0a0, 0x339bab5, 0x373f550, 0x373f6a5, 0x2f58400, 0x449fd20, 0x2f59670),
    (9, 0x49bca60, 0x49be462, 0x597c960, 0x597caa4, 0x47b2cd0, 0x549e040, 0x47b46f0),
]


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    body, doc = base+'/bodies.bin', base+'/census.json'
    rows = []
    for r in records:
        a = r['start']
        shared = r['end']-a == 1008
        label = 'Shared Hip3Deployer / OutcomeDeployer newtype reader' if shared else 'Hip3Deployer(User) MessagePack shim'
        row = dict(id=WINDOW_PREFIX+format(a,'x'), component='dex-registry', target='node115',
                   start=a, end=r['end'], label=f'{label} ({a:#x})', evidence=doc,
                   source=dict(path=body, encoding='binary', offset=r['offset'], length=r['end']-a,
                               body_sha256=r['placed_sha256']),
                   source_kind='Rust 1.95.0 ThinLTO with ELF witness placements',
                   target_body_sha256=r['target_body_sha256'],
                   boundary_basis='Complete #115 .eh_frame FDE and untruncated STT_FUNC')
        if shared:
            row['dependency'] = 'vendored-crates'
        rows.append(row)
    return dict(evidence_sha256={body:bodies_sha,doc:census_sha},windows=rows)


def objects(folder):
    funcs = {}
    for p in sorted((folder/'release/deps').glob('alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o')):
        obj = ELFFile(io.BytesIO(p.read_bytes()))
        for s in obj.get_section_by_name('.symtab').iter_symbols():
            if s['st_info']['type']=='STT_FUNC' and s['st_size']:
                funcs[s.name] = obj,obj.get_section(s['st_shndx']),s
    return funcs


def target():
    raw = BINARY_PATH.read_bytes()
    require(digest(raw)==HIGH['SHA'],'node #115')
    print('node #115',HIGH['SHA'])
    node = ELFFile(io.BytesIO(raw))
    frames = {f['start']:f for f in eh_frame_records(raw)[1]}
    rel = {o:a for o,t,a in struct.iter_unpack('<QQq',node.get_section_by_name('.rela.dyn').data()) if t==8}
    return node,frames,rel


def place(a, src, operands, bases):
    require(set(bases)=={r['offset'] for r in operands},'placement coverage')
    out = bytearray(src)
    for r in operands:
        i = r['offset']
        require(r['kind'] in (2,4) and r['addend']==-4 and r['width']==4 and
                src[i:i+4]==bytes(4), 'RELA')
        struct.pack_into('<i',out,i,bases[i]+r['addend']-(a+i))
    return bytes(out)


def run(folders):
    node,frames,rel = target()
    text,ro = [node.get_section_by_name(n) for n in ('.text','.rodata')]
    code,data = text.data(),ro.data()
    def body(a):
        i = a-text['sh_addr']
        return code[i:i+frames[a]['end']-a]
    def dest(b,a,i):
        return a+i+4+struct.unpack_from('<i',b,i)[0]
    def inbound(a,pc):
        b = body(a)
        require(a < pc <= frames[a]['end']-5 and b[pc-a]==0xe8,'parent call')
        return dest(b,a,pc-a+1)

    key = b'max_n_users_with_positions'
    pool = [ro['sh_addr']+m.start()+len(key) for m in re.finditer(key+b'Hip3Deployer',data)]
    require(len(pool)==3,'three HIP-3 pools')
    desc = b'tuple struct Address'
    require(data.count(desc)==1,'one expected string')
    label = ro['sh_addr']+data.index(desc)
    forbidden = {a for path in PATHS for a in path[-2:]}
    pending, witnesses = [], []
    for band,(batch,parent,site,other,second,near,shim,reader) in enumerate(PATHS,1):
        funcs = objects(folders[batch])
        require(inbound(parent,site)==shim and inbound(other,second)==reader,'two caller anchors')
        caller = body(other)
        name = dest(caller,other,second-other-4)
        require(caller[second-other-34:second-other-29]==bytes.fromhex('b90f000000') and
                caller[second-other-7:second-other-4]==bytes.fromhex('488d15') and
                read(node,name,15,'.rodata')==b'OutcomeDeployer','other name')
        root, = [n for n,(_,s,_) in funcs.items() if s.data_size==17 and 'Hip3Deployer' in n]
        obj,sec,_ = funcs[root]
        (keyref,lit),(tail,_) = fields(obj,sec)
        require((keyref['offset'],keyref['kind'],tail['offset'],tail['kind'])==(3,2,13,4)
                and lit.data()==b'Hip3Deployer' and sec.data()[12]==0xe9,'newtype')
        helper = tail['symbol']
        obj,sec,_ = funcs[helper]
        require('deserialize_newtype_struct' in helper and 'Hip3Deployer' in helper,'helper')
        edges = {r['offset']:(r,t) for r,t in fields(obj,sec)}
        require([(i,r['kind']) for i,(r,t) in edges.items()]==
                [(116,4),(399,2),(454,2),(502,2),(531,2),(834,4)],'helper ABI')
        # The other newtype's three references must agree with a complete
        # error object, including its dynamic relocation and message.
        witness = body(near)
        message = b'failed to fill whole buffer'
        error = edges[399][1]
        require(all(edges[i][1].name==error.name for i in (454,531)) and
                error.data()==struct.pack('<QQQ',0,27,37),'error words')
        (i,k,ad,_,msg), = relas(obj,error)
        require((i,k,ad)==(0,1,0) and msg.data()==message,'error relocation')
        hits = []
        for i in range(len(witness)-3):
            ptr = dest(witness,near,i)
            if ptr in rel and read(node,ptr+8,16,'.data.rel.ro')==error.data()[8:]:
                require(read(node,rel[ptr],27,'.rodata')==message,'message')
                hits.append((i,ptr))
        require(len(hits)==3 and len({ptr for _,ptr in hits})==1,'neighbor')
        err = hits[0][1]
        # Recover table from 18 section-relative compiler labels. Repeated
        # cells 3..12 supply a cheap filter on the whole .rodata search.
        table = edges[502][1]
        labels = []
        for i,k,ad,_,s in relas(obj,table):
            require(i==4*len(labels) and k==2 and s.name==sec.name and 0<=ad-i<1008,'table edge')
            labels.append(ad-i)
        require(len(labels)==18 and len(set(labels[3:13]))==1,'switch')
        candidates = []
        for m in re.finditer(rb'(?=(.{4})\1{9})',data,re.S):
            p = m.start()-12
            if p<0 or p%4 or p+72>len(data):
                continue
            va = p+ro['sh_addr']
            if all(va+d==reader+x for d,x in zip(struct.unpack_from('<18i',data,p),labels)):
                candidates.append(va)
        jump, = candidates

        # Rank the compatible signed visitors by VA just like the name pools.
        visit = edges[834][0]['symbol']
        vo,vs,_ = funcs[visit]
        vr = [r for r,_ in fields(vo,vs)]
        require('visit_i8' in visit and 'Address' in visit and vs.data_size==114,'signed visitor')
        visitors = []
        for a,f in sorted(frames.items()):
            if f['end']-a!=114:
                continue
            v = dest(body(a),a,35)
            method = rel.get(v+24)
            if method not in frames or frames[method]['end']-method!=25 or dest(body(method),method,14)!=label:
                continue
            if bp.compare(vs.data(),body(a),vr)['relocation_qualified']:
                visitors.append((a,v,method))
        require(len(visitors)==3,'address visitors')
        signed,v,method = visitors[band]
        require(read(node,v,24,'.data.rel.ro')==struct.pack('<QQQ',0,0,1) and
                body(method)[18:]==bytes.fromhex('ba14000000ffe0'),'Expected vtable')
        other_visit = visitors[3-band][0]
        # Nearest FDE of the extent established by the RE-001 address chain.
        hx = edges[116][0]['symbol']
        require('HexBytes' in hx and 'any_inner' in hx,'hex call')
        ranked = sorted((a for a,f in frames.items() if f['end']-a==2078),key=lambda a:abs(a-reader))
        require(abs(ranked[0]-reader)<abs(ranked[1]-reader),'unique nearest')
        hex_va = ranked[0]
        hex_size = funcs[hx][1].data_size
        require(hex_size==2083,'retained helper mismatch')
        print('batch',batch,'calls',hex(site),hex(second),'pool',hex(pool[band]),'error',hex(err),
              'switch',hex(jump),'signed',hex(signed),'hex',hex(hex_va),hex_size,'vs 2078')
        witnesses.append(dict(batch=batch,hip3=[parent,site],outcome=[other,second,name],
            neighbor=near,refs=hits,message=rel[err],table=jump,labels=labels,
            signed_candidates=visitors,text=label,hex_nearest=ranked[:2],hex_source_length=hex_size,
            hex_source_sha256=digest(funcs[hx][1].data()),hex_target_sha256=digest(body(hex_va))))
        for a,n,bases,wrong in [
            (shim,root,{3:pool[band],13:reader},{3:pool[3-band]}),
            (reader,helper,{116:hex_va,399:err,454:err,502:jump,531:err,834:signed},{834:other_visit})]:
            o,s,sy = funcs[n]
            src = s.data()
            require(sy['st_value']==0 and sy['st_size']==len(src)==frames[a]['end']-a,'complete function')
            rows = [r for r,_ in fields(o,s)]
            pending.append((a,n,o,s,rows,bases,place(a,src,rows,bases),place(a,src,rows,bases|wrong)))
    require({p[0] for p in pending}==forbidden,'four independent placements')
    # Only here use the four target bodies.
    result = bytearray()
    records = []
    for a,n,o,s,rows,bases,placed,wrong in pending:
        src,tgt = s.data(),body(a)
        cmp = bp.compare(src,tgt,rows)
        require(cmp['relocation_qualified'] and placed==tgt and wrong!=tgt and
                bp.compare(wrong,tgt,rows)['relocation_qualified'],'placed comparison and band swap')
        for j,r in enumerate(rows):
            require(not bp.compare(src,tgt,rows[:j]+rows[j+1:])['relocation_qualified'],'omission')
            require(place(a,src,rows,bases|{r['offset']:bases[r['offset']]+1})!=tgt,'redirect')
            r['symbol'] = re.sub(r'\.llvm\.\d+$','',r['symbol'])
        require(not bp.compare(HIGH['flipped'](src,0),tgt,rows)['relocation_qualified'],'entry')
        eh = unwind(node,frames[a],n,o,s)
        print(hex(a),'raw',cmp['raw_equal_bytes'],'fixed',cmp['non_relocation_bytes'],
              'fields',len(rows),'placed',len(placed),'CFI OK')
        records.append(dict(start=a,end=a+len(src),offset=len(result),symbol=n,frame=frames[a],
            unlinked=src.hex(),relocations=rows,bases=bases,comparison=cmp,unwind=eh,
            placed_sha256=digest(placed),target_body_sha256=digest(tgt)))
        result.extend(placed)
    require(len({r['placed_sha256'] for r in records})==4 and len({r['unlinked'] for r in records})==2,'twins')
    print('PASS omissions, entry changes, redirects and cross-band substitutions')
    return result,dict(target_sha256=HIGH['SHA'],records=records,witnesses=witnesses)


if __name__=='__main__':
    sys.path.insert(0,str(ITEMS/'RE-010-dex-cap-tree'))
    from tree import ELFFile,BINARY_PATH,bp,digest,eh_frame_records,read,relas,require,unwind
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        folders = {}
        for batch in (12,9):
            label = Path(tmp).name+str(batch)
            subprocess.run(['bash',PAIR/'build.sh',label,str(batch)],check=True,stdout=sys.stderr)
            folder = ROOT/'work/deployer'/label
            folders[batch] = Path(tmp)/str(batch)
            folder.rename(folders[batch])
            folders[batch] /= 'target'
        result,doc = run(folders)
    text = json.dumps(doc,sort_keys=True,separators=(',',':'))+'\n'
    if sys.argv[1:]==['--write']:
        (HERE/'bodies.bin').write_bytes(result)
        (HERE/'census.json').write_text(text, encoding="utf-8")
    elif sys.argv[1:] or (HERE/'bodies.bin').read_bytes()!=result or (HERE/'census.json').read_text(encoding="utf-8")!=text:
        raise SystemExit('usage: census.py [--write], or stale evidence')
