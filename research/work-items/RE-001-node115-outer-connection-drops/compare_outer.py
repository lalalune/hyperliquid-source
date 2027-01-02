"""RE-001 #3929. Outer futures and shared descriptor cleanup in node 115. MIT."""
import io
import json
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
CAP=Path('research/work-items/RE-001-node115-connection-captures')
sys.path.insert(0,str(CAP))
from check_captures import (Image,TARGET,SHA,sha,ELFFile,read,fields,ref_name,load_fdes,
    eh_frame_records,unwind,dest,inv,RESUME,CLEAN,FIRST,SECOND,A,C,E,F,ARC,AUTH,SLOTS)

BASE='3dc4885888942e34ec993a8b8a346b6c2c229f15'
LEFT,RIGHT=0x2a9e0f0,0x2a9fca0
WAIT,IO,PAIR,END,REG,CTX,CLOSE=0x2a9dcd0,0x2abac90,0x2a9fc30,0x26eace0,0x2abbe70,0x2a96c30,0x64dfe78
ROLES={LEFT:'tasks..listen$LT$5_',RIGHT:'tasks..listen$LT$6_',IO:'tasks..socket..TcpListener',
       PAIR:'core..option..Option$LT$$LP$alloc..sync..Arc$LT$shared..Cell$LT$1_'}
HELPERS={WAIT:'tasks..Wait',FIRST:'tasks..Config$LT$5_',SECOND:'tasks..Config$LT$6_',
         END:'6socket10deregister',AUTH:'tasks..Auth',CTX:'tasks..Context',
         REG:'tasks..socket..Registration',CLOSE:'close',RESUME:'_Unwind_Resume',
         CLEAN:'panic_in_cleanup',A:'9drop_slow',C:'9drop_slow',E:'9drop_slow',
         F:'9drop_slow',ARC:'9drop_slow'}
LINKS={IO:[END,CLOSE,REG,CLOSE,REG,RESUME,CLEAN],PAIR:[A,C,C,RESUME,CLEAN]}
for a,cfg,peer in [(LEFT,FIRST,E),(RIGHT,SECOND,F)]:
    LINKS[a]=[WAIT,cfg,AUTH,END,CLOSE,REG,peer,A,C,ARC,AUTH,END,CLOSE,REG,CTX,
              C,CLEAN,PAIR,ARC,AUTH,CLOSE,REG,CLEAN,CLOSE,REG,CLEAN,IO,CTX,
              IO,CTX,RESUME,cfg,AUTH,IO,CTX,CLEAN]


def section(obj,key):
    s,=[s for s in obj.iter_sections() if s.name.startswith('.text.') and 'drop_in_place$LT$'+key in s.name]
    idx=obj.get_section_index(s.name)
    fn,=[q for q in obj.get_section_by_name('.symtab').iter_symbols()
         if q['st_info']['type']=='STT_FUNC' and q['st_shndx']==idx]
    if not (fn['st_value']==0 and fn['st_size']==s.data_size):
        raise AssertionError()
    return s


def run(root):
    img=Image(TARGET.read_bytes())
    if not (sha(img.data)==SHA):
        raise AssertionError()
    print('node 115',SHA,'registry',BASE)
    ends=dict(load_fdes(img.data))
    frames={r['start']:dict(r,end=ends[r['start']]) for r in eh_frame_records(img.data)[1]
            if r['start'] in LINKS}
    inv.BASE=BASE
    registry,_=inv.registry(img,ends)
    if not (registry.keys() & LINKS.keys()=={IO,PAIR}):
        raise AssertionError()
    if not (all(registry[a]['dependency']=='rust-core' for a in [IO,PAIR])):
        raise AssertionError()
    prior=(CAP/'records.json').read_bytes()
    if not (sha(prior)=='fefa5b37ab3ced9945bc6a2377f47dbfb7617fea3b2c9f4149e0b3175153f1c6'):
        raise AssertionError()
    cap=json.loads(prior)
    if not (cap['target']==SHA):
        raise AssertionError()
    elf=ELFFile(io.BytesIO(img.data))
    rela=elf.get_section_by_name('.rela.dyn')
    slot,=[r for r in rela.iter_relocations() if r['r_offset']==CLOSE]
    if not (slot['r_info_type']==6 and slot['r_addend']==0):
        raise AssertionError()
    if not (elf.get_section(rela['sh_link']).get_symbol(slot['r_info_sym']).name=='close'):
        raise AssertionError()
    objects={m:ELFFile(io.BytesIO((root/(m+'.o')).read_bytes())) for m in ('normal','wide','tokio_test')}
    obj=objects['normal']
    secs={a:section(obj,k) for a,k in ROLES.items()}
    bindings={}
    rows={}
    for a,s in secs.items():
        t=read(img,a,ends[a]-a)
        b=s.data()
        if not (len(t)==len(b)):
            raise AssertionError()
        refs=[]
        mask=set()
        for (o,k,add,q),d in zip(fields(obj,s),LINKS[a],strict=True):
            name=ref_name(obj,q)
            if not (add==-4 and b[o:o+4]==bytes(4)):
                raise AssertionError()
            if not (bindings.setdefault(d,name)==name):
                raise AssertionError()
            if d in secs:
                if not ('.text.'+name==secs[d].name):
                    raise AssertionError()
            else:
                if not (HELPERS[d] in name):
                    raise AssertionError()
            if d in SLOTS or d==CLOSE:
                if not (k==9 and b[o-2:o] in (b'\xff\x15',b'\xff\x25')):
                    raise AssertionError()
                if d==CLOSE:
                    if not (name=='close'):
                        raise AssertionError()
                else:
                    if not (img.relative[d]==SLOTS[d]):
                        raise AssertionError()
            else:
                if not (k==4 and b[o-1] in (0xe8,0xe9)):
                    raise AssertionError()
                if not (d in ends or (d==RESUME and img.within(d,'.plt'))):
                    raise AssertionError()
            refs.append([o,k,add,name,d])
            mask.update(range(o,o+4))
        if not (len(mask)==4*len(refs)):
            raise AssertionError()

        def fixed(x):
            return len(b)==len(x) and all(i in mask or v==x[i] for i,v in enumerate(b))

        def good(x):
            return fixed(x) and all(dest(x,a,o)==d for o,k,ad,n,d in refs)

        if not (good(t) and not good(t[:-1]) and not good(t+b'\0')):
            raise AssertionError()
        for i,v in enumerate(t):
            if not (not good(t[:i]+bytes([v^1])+t[i+1:])):
                raise AssertionError()
        candidates=[v for v,e in ends.items() if e-v==len(t)]
        hits=[[v,*[dest(x,v,o) for o,*_ in refs]] for v in candidates if fixed(x:=read(img,v,len(b)))]
        if not ([h[0] for h in hits if h[1:]==LINKS[a]]==[a]):
            raise AssertionError()
        u=unwind(img,obj,s,frames[a])
        r=rows[hex(a)]=dict(start=a,end=ends[a],source=b.hex(),target=t.hex(),symbol=s.name,
            fields=refs,raw=sum(x==y for x,y in zip(b,t)),fixed=len(b)-len(mask),
            same_size=len(candidates),fixed_hits=hits,unwind=u,registry=registry.get(a,{}).get('id'))
        print(hex(a),len(b),'raw',r['raw'],'fixed',r['fixed'],'fields',len(refs),
              'FDE fixed',u['same_fixed'],'LSDA',len(u['lsda_hex'])//2,'hits',len(hits),'of',len(candidates))
        if a in (LEFT,RIGHT):
            group,=[g for g in cap['routes']['groups'] if g['outer']['drop'][0]==a]
            table=group['outer']['table']
            if not (img.relative[table]==a and img.relative[table+24]==group['outer']['poll'][0]):
                raise AssertionError()
            if not (read(img,table+8,16)==bytes.fromhex(group['outer']['layout'])):
                raise AssertionError()
            r['outer']=group['outer']
            alt=RIGHT if a==LEFT else LEFT
            if not ({h[0] for h in hits}=={LEFT,RIGHT}):
                raise AssertionError()
            swaps=[]
            for (o,k,ad,n,d),wrong in zip(refs,LINKS[alt],strict=True):
                if d!=wrong:
                    x=t[:o]+(wrong-a-o-4).to_bytes(4,'little',signed=True)+t[o+4:]
                    if not (fixed(x) and not good(x)):
                        raise AssertionError()
                    swaps.append([o,d,wrong])
            if not (len(swaps)==3):
                raise AssertionError()
            r['swaps']=swaps
            r['controls']={}
            for mode in ('wide','tokio_test'):
                bad=objects[mode]
                other=section(bad,ROLES[a])
                x=other.data()
                if not (not fixed(x)):
                    raise AssertionError()
                diff=[i for i,v in enumerate(b) if i not in mask and x[i]!=v] if len(x)==len(t) else None
                print(' ',mode,len(x),diff)
                r['controls'][mode]=dict(source=x.hex(),symbol=other.name,differences=diff,
                    fields=[[o,k,ad,ref_name(bad,q)] for o,k,ad,q in fields(bad,other)])
    if not (set(bindings)==set(HELPERS)|{PAIR,IO}):
        raise AssertionError()
    if not (len(set(bindings.values()))==len(bindings)):
        raise AssertionError()
    for a in (FIRST,SECOND,AUTH):
        same=section(obj,HELPERS[a])
        if not (same.data().hex()==cap['windows'][hex(a)]['source']):
            raise AssertionError()
        if not ('.text.'+bindings[a]==same.name):
            raise AssertionError()
    split=cap['review']['components']['node-runtime']
    for a in (LEFT,RIGHT):
        entry=cap['review']['additions']['node-runtime'][hex(a)]
        if not (entry==[a,ends[a],'outer task drop','open']):
            raise AssertionError()
        split['comparisons']['open']-=1
        split['comparisons']['reloc']+=1
    if not (split['intervals']==sum(split['comparisons'].values())==766):
        raise AssertionError()
    print('node-runtime',split)
    helpers={}
    for d in sorted(set(bindings)|{SLOTS[s] for s in bindings if s in SLOTS}):
        if d in ends:
            w=registry.get(d,{})
            helpers[hex(d)]=[d,ends[d],w.get('id'),w.get('dependency') or w.get('component'),inv.status(w)]
    return json.dumps(dict(target=SHA,snapshot=BASE,previous=sha(prior),windows=rows,
        helpers=helpers,close=dict(slot.entry),slots={d:SLOTS[d] for d in bindings if d in SLOTS},
        review=split),indent=2,sort_keys=True)+'\n'


if __name__=='__main__':
    if not (__debug__):
        raise AssertionError()
    result=run(Path(sys.argv[1]))
    output=HERE/'records.json'
    if sys.argv[2:]==['--write']:
        output.write_text(result)
    else:
        if not (output.read_text()==result):
            raise AssertionError()
