"""RE-001 #3929 | observer cleanup from a 608-byte constructor. Static only, MIT."""
from pathlib import Path
import json
import sys

import runpy
from types import SimpleNamespace
timer = SimpleNamespace(**runpy.run_path("research/work-items/RE-001-node115-driver-timing/census.py"))
from byte_progress import compare

c = timer.c
CTOR, OPTIONAL, TOKEN, STREAM = 0x1548bb0, 0x154f790, 0x154f5b0, 0x154f2a0
FREE, CLEAN, RESUME, RELEASE = timer.FREE, timer.CLEAN, timer.RESUME, 0x64e10a0
SLOTS = {FREE: 0x635de30, CLEAN: 0x1680cab, RELEASE: 0x1570bf0}
OUTER = 0x154f4c0
TARGETS = {
    OUTER: [FREE]*3+[OPTIONAL]*3+[RESUME,CLEAN],
    OPTIONAL: [STREAM, FREE, RELEASE, FREE, FREE, TOKEN, CLEAN, FREE, RESUME],
    TOKEN: [RELEASE, FREE, FREE, RESUME],
}
TAGS = {CTOR: 'observe', OUTER: 'drop_in_place$LT$observer..Observer', OPTIONAL: 'drop_in_place$LT$core..option..Option$LT$node115_base..daily_liner..DailyLiner',
        TOKEN: 'drop_in_place$LT$node115_base..registration..Registration',
        STREAM: 'drop_in_place$LT$node115_base..record_writer..RecordWriter'}


def replay(root):
    img = c.Image(c.TARGET.read_bytes())
    if not (c.sha(img.data) == c.SHA and __debug__):
        raise AssertionError()
    ends = dict(c.load_fdes(img.data))
    frames = {r['start']: r for r in c.eh_frame_records(img.data)[1] if r['start'] in TARGETS}
    print('node 115', c.SHA)
    node = c.load(c.TARGET)
    timer.plt(node, RESUME, timer.imports(node))
    for slot, a in SLOTS.items():
        if not (img.relative[slot] == a and a in ends):
            raise AssertionError()
    linked = c.load(root/'libobserver.so')
    dynamic = timer.imports(linked)
    funcs = {s.name: (s['st_value'],s['st_size']) for s in linked.get_section_by_name('.symtab').iter_symbols()
             if s['st_info']['type']=='STT_FUNC' and s['st_size']}
    local = {r['r_offset']: r['r_addend'] for r in linked.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_info_type']==8}
    parts = {}
    for path in root.glob('observer.observer.*rcgu.o'):
        obj = c.load(path)
        for s in obj.get_section_by_name('.symtab').iter_symbols():
            if s['st_info']['type']!='STT_FUNC' or not s['st_size']:
                continue
            for a, tag in TAGS.items():
                if s.name == tag or a != CTOR and tag in s.name:
                    sec = obj.get_section(s['st_shndx'])
                    if not (a not in parts and sec.name=='.text.'+s.name):
                        raise AssertionError()
                    pc,n = funcs[s.name]
                    if not (s['st_value']==0 and s['st_size']==sec.data_size==n):
                        raise AssertionError()
                    parts[a] = obj,sec,pc
    if not (parts.keys()==TAGS.keys()):
        raise AssertionError()
    records = {}
    for a in TAGS:
        obj,sec,pc=parts[a]
        b=sec.data()
        t=c.read(img,a,ends[a]-a)
        y=timer.fetch(linked,pc,len(b))
        fields=c.raw(obj,sec)['fields']
        record=records[hex(a)]=dict(end=ends[a],symbol=sec.name[6:],source=b.hex(),target=t.hex(),
                                     linked=pc,linked_hex=y.hex(),fields=fields)
        if a not in TARGETS:
            print(hex(a),'extent mismatch',len(t),len(b))
            if not (len(t)!=len(b)):
                raise AssertionError()
            if a==CTOR:
                # The otherwise unequal constructor must actually use this option drop.
                sites=[o for o,k,add,name in fields if name.removeprefix('.text.')==parts[OPTIONAL][1].name[6:]]
                if not (len(sites)==4 and all(c.dest(y,pc,o)==parts[OPTIONAL][2] for o in sites)):
                    raise AssertionError()
                record['cleanup_fields']=sites
            continue
        if not (len(t)==len(b)):
            raise AssertionError()
        links=TARGETS[a]
        masks=[]
        for (o,k,add,name),d in zip(fields,links,strict=True):
            x=c.dest(y,pc,o)
            if not (add==-4 and b[o:o+4]==bytes(4) and c.dest(t,a,o)==d):
                raise AssertionError()
            if d in parts:
                if not (k==4 and name.removeprefix('.text.')==parts[d][1].name[6:] and x==parts[d][2]):
                    raise AssertionError()
            elif d==RESUME:
                if not (k==4 and name=='_Unwind_Resume'):
                    raise AssertionError()
                timer.plt(linked,x,dynamic)
            else:
                if not (k==9 and {FREE:'_rjem_sdallocx',CLEAN:'panic_in_cleanup',RELEASE:'registration..Registration$u20$as'}[d] in name):
                    raise AssertionError()
                if not (local[x]==funcs[name][0]):
                    raise AssertionError()
            masks.append(dict(offset=o,kind=k,addend=add,node=d,linked=x))
        result=compare(b,t,masks)
        if not (result['relocation_qualified'] and compare(y,t,masks)['relocation_qualified']):
            raise AssertionError()
        covered={i for m in masks for i in range(m['offset'],m['offset']+4)}
        def same(z):
            return len(z)==len(b) and all(i in covered or z[i]==v for i,v in enumerate(b))
        def refs(z,start):
            return [c.dest(z,start,m['offset']) for m in masks]
        def valid(z):
            return same(z) and refs(z,a)==links
        if not (valid(t) and not valid(t[:-1]) and not valid(t+b'\0')):
            raise AssertionError()
        if not (all(not valid(t[:i]+bytes([v^1])+t[i+1:]) for i,v in enumerate(t))):
            raise AssertionError()
        hits=[[p,*refs(z,p)] for p,e in ends.items() if e-p==len(b) and same(z:=c.read(img,p,len(b)))]
        bound=[p for p,*v in hits if v==links]
        if not (a in bound):
            raise AssertionError()
        if a in (OUTER,OPTIONAL):
            if not (bound==[a]):
                raise AssertionError()
            twin = 0x4770650 if a==OUTER else 0x4770830
            alt={OPTIONAL:0x4770830,TOKEN:0x47706e0,STREAM:0x4770570}
            if not ([twin,*[alt.get(v,v) for v in links]] in hits):
                raise AssertionError()
        else:
            if not (0x47706e0 in bound):
                raise AssertionError()
        unwind=c.unwind(img,obj,sec,frames[a])
        raw=sum(u==v for u,v in zip(t,y))
        record.update(metrics=result,linked_raw=raw,relocations=masks,hits=hits,bound=bound,unwind=unwind)
        print(hex(a),len(t),result['raw_equal_bytes'],raw,result['non_relocation_bytes'],
              len(masks),len(hits),len(bound),len(unwind['lsda_hex'])//2,unwind['same_fixed'])
    return dict(target=c.SHA,records=records,slots=SLOTS)


if __name__=='__main__':
    data = replay(Path(sys.argv[1]))
    out = Path(__file__).with_name('objects.json')
    raw = json.dumps(data,sort_keys=True,indent=2)+'\n'
    if '--write' in sys.argv:
        out.write_text(raw)
    if not (out.read_text()==raw):
        raise AssertionError()
