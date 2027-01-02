"""RE-001 #3929. Six to thirteen complete observer cleanup frames in one link, node #115. MIT."""
import json
import struct
from pathlib import Path
import sys

BASE = Path('research/work-items')
PARENT = BASE/'RE-001-node115-driver-timing/observer'
sys.path.insert(0, str(PARENT))
from compare115 import c, timer, compare, OUTER, OPTIONAL, TOKEN, STREAM, FREE, RELEASE, CLEAN, RESUME, CTOR, SLOTS

OPEN, FLUSH, ERROR, BUFFER, OTHER, CLOSE = 0x14c3950, 0x1533e80, 0x14c4d00, 0x154ea30, 0x1538380, 0x64dfe78
TAGS = {
    CTOR: 'observe',
    OUTER: 'drop_in_place$LT$observer..Observer',
    OPTIONAL: 'Option$LT$observer..daily_liner..DailyLiner',
    TOKEN: 'drop_in_place$LT$node115_base..registration..Registration',
    STREAM: 'drop_in_place$LT$observer..record_writer..RecordWriter',
    BUFFER: 'Option$LT$std..io..buffered..bufwriter..BufWriter',
    OPEN: '5Liner6writer17h',
    FLUSH: '9flush_buf17h',
    ERROR: 'drop_in_place$LT$std..io..error..Error',
}


ALLOC,FAIL,OLDER,OPTIONS,PANIC = 0x64df480,0x64df498,0x14c48d0,0x15b6b70,0x14c3ac0
IMPORTS={timer.COPY:'memcpy',CLOSE:'close',0x64dffc0:'write',0x64dffc8:'__errno_location',0x64df568:'memmove'}
LOCAL={**SLOTS,ALLOC:0x6355830,FAIL:0x141e264,0x64df570:0x16817e0,0x64df578:0x5caa040}
PREFIX=b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/'
DATA={
    0x63fd680:(b'failed to write the buffered data',23,0),
    0x64c34d0:(PREFIX+b'std/src/io/buffered/bufwriter.rs',211,29),
    0x64c3960:(PREFIX+b'core/src/slice/index.rs',1020,51),
}


UNIX={
    0x5c97060: (4,'File6open_c',454),
    0x5c810e0: (2,'File4open0Bd_',33),
    0x5c78c10: (4,'run_with_cstr_allocating',184),
}


DISPLAY, FORMAT, LOCATION = 0x1500960, 0x4304a5, 0x63f8e10


def evidence(split,twins,failure):
    std=json.loads((BASE/'RE-001-node115-foundation-liner/records.json').read_bytes())
    row,=[r for r in std['records'] if r['start']==FLUSH]
    if not (std['target_sha256']==c.SHA):
        raise AssertionError()
    yield FLUSH,row['source_body_sha256'],[(v['offset'],v['target']) for v in row['bindings']]
    if split:
        lazy,=[r for r in std['records'] if r['start']==OPEN]
        yield OPEN,lazy['source_body_sha256'],[(v['offset'],v['target']) for v in lazy['bindings']]
        if twins:
            if failure:
                io=json.loads((BASE/'RE-001-node115-foundation-io-diagnostics/comparisons.json').read_bytes())
                if not (io['target_sha256']==c.SHA):
                    raise AssertionError()
                diag,=[r for r in io['roots'] if r['start']==PANIC]
                yield PANIC,diag['source_sha256'],[(v['offset'],int(v['target_operand'],16)) for v in diag['bindings']]
            for a in ([OLDER,OPTIONS,DISPLAY] if failure else [OLDER,OPTIONS]):
                r,=[r for r in std['records'] if r['start']==a]
                yield a,r['source_body_sha256'],[(v['offset'],v['target']) for v in r['bindings']]
        # Both sysroot copies have the same object bytes and destination vector.
        err, = [r for r in std['rechecked'] if r['start']==ERROR]
        for a in ERROR,OTHER:
            yield a,err['source_body_sha256'],[(v['offset'],v['target']) for v in err['bindings']]
    parent = json.loads((PARENT/'objects.json').read_bytes())
    sibling = json.loads((BASE/'RE-001-node115-foundation-stream-release/records.json').read_bytes())
    if not (parent['target'] == sibling['target_sha256'] == c.SHA):
        raise AssertionError()
    for a in (OUTER, OPTIONAL, TOKEN):
        r = parent['records'][hex(a)]
        yield a, c.sha(bytes.fromhex(r['source'])), [(v['offset'],v['node']) for v in r['relocations']]
    for r in sibling['records']:
        if r['start'] in (STREAM, BUFFER):
            yield r['start'], r['source_body_sha256'], [(v['offset'],v['destination']) for v in r['bindings']]


def main(root,split,twins,failure):
    if not (__debug__):
        raise AssertionError()
    img = c.Image(c.TARGET.read_bytes())
    if not (c.sha(img.data) == c.SHA):
        raise AssertionError()
    print('node 115',c.SHA)
    ends = dict(c.load_fdes(img.data))
    ref = {a:(digest,bindings) for a,digest,bindings in evidence(split,twins,failure)}
    if twins:
        LOCAL[0x64e0a30]=0x167e030
        DATA[0x64c2fb8]=(b'file name contained an unexpected NUL byte',20,0)
    if failure:
        LOCAL.update({0x64df4b0:0x5ca84b0,0x64df6b8:0x1680e80,0x64df720:0x167fa70})
    if not (set(ref)==({PANIC,DISPLAY} if failure else set()) | ({OLDER,OPTIONS} if twins else set()) | {OUTER,OPTIONAL,TOKEN,STREAM,BUFFER,FLUSH} | ({OPEN,ERROR,OTHER} if split else set())):
        raise AssertionError()
    frames = {r['start']:r for r in c.eh_frame_records(img.data)[1] if r['start'] in ref}
    linked = c.load(root/'libobserver.so')
    imports = timer.imports(linked)
    node = c.load(c.TARGET)
    native = timer.imports(node)
    timer.plt(node,RESUME,native)
    if not (native[CLOSE]==(6,'close')):
        raise AssertionError()
    funcs = {s.name:(s['st_value'],s['st_size']) for s in linked.get_section_by_name('.symtab').iter_symbols()
             if s['st_info']['type']=='STT_FUNC' and s['st_size']}
    local = {r['r_offset']:r['r_addend'] for r in linked.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_info_type']==8}
    objects = [c.load(o) for o in sorted(root.glob('observer.observer.*rcgu.o'))]
    if not (len(objects)==(4 if twins else 3 if split else 1)):
        raise AssertionError()
    tags = dict(TAGS)
    units = {a:0 for a in tags}
    if split:
        tags[OTHER]=tags[ERROR]
        tags[OPTIONS]='11OpenOptions4open17h'
        tags[PANIC]='5Liner6writer28_'
        units[FLUSH]=units[OTHER]=units[OPTIONS]=2
        units[PANIC]=0
    if twins:
        tags[OLDER]=tags[BUFFER]
        units[OLDER]=0
        units.update({a:2 for a in (CTOR,OUTER,OPTIONAL,TOKEN,STREAM,BUFFER,ERROR)})
        units[FLUSH]=units[OTHER]=3
    if failure:
        tags[PANIC]='11open_failed17h'
        tags[DISPLAY]='$RF$T$u20$as$u20$core..fmt..Display$GT$3fmt'
        units[PANIC]=2
        units[DISPLAY]=0
    symbols = list(linked.get_section_by_name('.symtab').iter_symbols())
    parts = {}
    for a,tag in tags.items():
        obj=objects[units[a]]
        sym, = [v for v in obj.get_section_by_name('.symtab').iter_symbols()
                if v['st_info']['type']=='STT_FUNC' and v['st_size']
                and (v.name==tag or a!=CTOR and tag in v.name)]
        sec=obj.get_section(sym['st_shndx'])
        if not (sec.name==('.text.unlikely.' if a==PANIC else '.text.')+sym.name and sym['st_value']==0 and sym['st_size']==sec.data_size):
            raise AssertionError()
        pcs=[v['st_value'] for v in symbols if v.name==sym.name and v['st_size']==sec.data_size]
        if split and a==BUFFER:
            # Two local symbols have identical names and sizes. Follow release.
            _,release,origin=parts[STREAM]
            offsets=[o for o,d in ref[STREAM][1] if d==BUFFER]
            if not (len(offsets)==2):
                raise AssertionError()
            pc,={c.dest(timer.fetch(linked,origin,release.data_size),origin,o) for o in offsets}
            if not (len(pcs)==2 and pc in pcs):
                raise AssertionError()
        elif a==OLDER:
            _,writer,origin=parts[OPEN]
            off,=[o for o,d in ref[OPEN][1] if d==OLDER]
            pc=c.dest(timer.fetch(linked,origin,writer.data_size),origin,off)
            if not (pcs==[pc] and pc!=parts[BUFFER][2]):
                raise AssertionError()
        else:
            pc,=pcs
        parts[a]=(sym.name,sec,pc)
    if not (len(set(pc for _,_,pc in parts.values()))==len(parts)):
        raise AssertionError()
    result = {}
    redirects = 0
    for a,(digest,bound) in ref.items():
        name,sec,pc = parts[a]
        obj=objects[units[a]]
        b = sec.data()
        if not (c.sha(b)==digest and ends[a]==a+len(b)):
            raise AssertionError()
        t = c.read(img,a,len(b))
        y = timer.fetch(linked,pc,len(b))
        masks=[]
        for (o,k,add,sym),(index,d) in zip(c.raw(obj,sec)['fields'],bound,strict=True):
            if not (o==index and add==-4 and b[o:o+4]==bytes(4) and c.dest(t,a,o)==d):
                raise AssertionError()
            x=c.dest(y,pc,o)
            if d==RESUME:
                if not (k==4 and sym=='_Unwind_Resume'):
                    raise AssertionError()
                timer.plt(linked,x,imports)
            elif d in IMPORTS:
                if not (k==9 and sym==IMPORTS[d] and imports[x]==native[d]==(6,sym)):
                    raise AssertionError()
            elif d==FORMAT:
                if not (k==2 and timer.fetch(linked,x,6)==c.read(img,d,6)==bytes.fromhex("c0023a20c000")):
                    raise AssertionError()
            elif d==LOCATION:
                if not (k==2 and failure):
                    raise AssertionError()
                for raw,line,col,record,filename,get in (
                    (b'base/src/liner.rs',75,29,d,img.relative[d],lambda a,n:c.read(img,a,n)),
                    (str(PARENT/'linked/failure.rs').encode(),132,9,x,local[x],lambda a,n:timer.fetch(linked,a,n))):
                    if not (get(record,24)==struct.pack('<QQII',0,len(raw),line,col)):
                        raise AssertionError()
                    if not (get(filename,len(raw))==raw):
                        raise AssertionError()
                print('panic locations checked separately',hex(d),hex(x))
            elif d in DATA:
                raw,line,col=DATA[d]
                if not (k==2 and timer.fetch(linked,x,24)==c.read(img,d,24)==struct.pack('<QQII',0,len(raw),line,col)):
                    raise AssertionError()
                if not (timer.fetch(linked,local[x],len(raw))==c.read(img,img.relative[d],len(raw))==raw):
                    raise AssertionError()
            elif d in UNIX:
                kind,tag,size=UNIX[d]
                if not (twins and k==kind and tag in sym and funcs[sym]==(x,size)):
                    raise AssertionError()
                if not (ends[d]-d==size):
                    raise AssertionError()
            elif d in LOCAL:
                if not (k==9 and img.relative[d]==LOCAL[d] and local[x]==funcs[sym][0]):
                    raise AssertionError()
                if not ({0x64df4b0:'5ErrorNtNt',0x64df6b8:'panic_fmt',0x64df720:'9Formatter3pad',
                        0x64e0a30:'from_bytes_with_nul',ALLOC:'_rjem_malloc',FAIL:'handle_error',FREE:'_rjem_sdallocx', RELEASE:'registration..Registration$u20$as',
                        CLEAN:'panic_in_cleanup',0x64df570:'slice_index_fail',0x64df578:'BufGuard'}[d] in sym):
                    raise AssertionError()
            else:
                # Single-unit compilation coalesces the two error destructors.
                key=ERROR if not split and d==OTHER else d
                # This compiler folds the two target buffer drops at the two callers.
                target,_,expected=parts[BUFFER if d==OLDER and not twins else key]
                # c.raw removes the .text. prefix from section references.
                if not (k==(2 if d==DISPLAY else 4) and sym.removeprefix('unlikely.' if d==PANIC else '.text.')==target):
                    raise AssertionError()
                if not (x==expected):
                    raise AssertionError()
                if d in ref:
                    redirects+=1
                    flip=y[:o]+bytes([y[o]^1])+y[o+1:]
                    if not (c.dest(flip,pc,o)!=expected):
                        raise AssertionError()
            masks.append(dict(offset=o,kind=k,addend=add,symbol=sym,node=d,linked=x))
        metrics=compare(b,t,masks)
        if not (metrics['relocation_qualified'] and compare(y,t,masks)['relocation_qualified']):
            raise AssertionError()
        fixed=set(range(len(t)))-{m['offset']+i for m in masks for i in range(4)}
        if not (all(b[i]==t[i]==y[i] for i in fixed)):
            raise AssertionError()
        def valid(z):
            return len(z)==len(t) and all(z[i]==b[i] for i in fixed) and all(c.dest(z,a,o)==d for o,d in bound)
        if not (valid(t) and not valid(t[:-1]) and not valid(t+b'\0')):
            raise AssertionError()
        if not (all(not valid(t[:i]+bytes([v^1])+t[i+1:]) for i,v in enumerate(t))):
            raise AssertionError()
        if twins and a in (STREAM,OPEN):
            for o,d in bound:
                if d not in (BUFFER,OLDER):
                    continue
                wrong=OLDER if d==BUFFER else BUFFER
                misroute=t[:o]+struct.pack('<i',wrong-a-o-4)+t[o+4:]
                if not (c.dest(misroute,a,o)==wrong and not valid(misroute)):
                    raise AssertionError()
        if split and a in (STREAM,BUFFER,FLUSH,OLDER,PANIC):
            o,d=next((o,d) for o,d in bound if d in (ERROR,OTHER))
            wrong=OTHER if d==ERROR else ERROR
            misroute=t[:o]+struct.pack('<i',wrong-a-o-4)+t[o+4:]
            if not (c.dest(misroute,a,o)==wrong and not valid(misroute)):
                raise AssertionError()
        unwind=c.unwind(img,obj,sec,frames[a])
        if not (unwind['same_fixed']):
            raise AssertionError()
        raw=sum(x==v for x,v in zip(y,t))
        print(hex(a),len(t),metrics['raw_equal_bytes'],raw,len(fixed),len(masks),
              len(unwind['lsda_hex'])//2,unwind['same_fixed'])
        result[hex(a)]=dict(symbol=name,end=ends[a],linked=pc,linked_hex=y.hex(),source=b.hex(),
                            target=t.hex(),metrics=metrics,linked_raw=raw,fields=masks,unwind=unwind)
    if not (redirects==(20 if failure else 17 if twins else 13 if split else 9)):
        raise AssertionError()
    print('internal reference mutations rejected' if failure else 'direct internal redirects rejected',redirects)
    ctor,pc=parts[CTOR][1:]
    fields=[o for o,k,add,s in c.raw(objects[units[CTOR]],ctor)['fields'] if s.removeprefix('.text.')==parts[OPTIONAL][0]]
    body=timer.fetch(linked,pc,ctor.data_size)
    if not (len(fields)==4):
        raise AssertionError()
    dests={c.dest(body,pc,o) for o in fields}
    ctor_option,=dests
    gaps={}
    if not (ctor_option==parts[OPTIONAL][2]):
        raise AssertionError()
    if split:
        old,=[f for f in result[hex(OPEN)]['fields'] if f['node']==OLDER]
        if not ((old['linked']==parts[BUFFER][2]) == (not twins) and OLDER!=BUFFER):
            raise AssertionError()
        for target,extent in ((OPTIONS,292),(PANIC,103)):
            if target in ref:
                continue
            name,sec,pc=parts[target]
            if not (sec.data_size==ends[target]-target==extent):
                raise AssertionError()
            gaps[hex(target)]=dict(symbol=name,end=ends[target],linked=pc,source=sec.data().hex(),
                                   target=c.read(img,target,extent).hex(),fields=c.raw(objects[units[target]],sec)['fields'])
        if not (ends[OLDER]-OLDER==parts[BUFFER][1].data_size==133):
            raise AssertionError()
        twin=c.read(img,OLDER,133)
        b=result[hex(BUFFER)]
        if not (compare(bytes.fromhex(b['source']),twin,b['fields'])['relocation_qualified']):
            raise AssertionError()
        if not (all(c.dest(twin,OLDER,f['offset'])==f['node'] for f in b['fields'])):
            raise AssertionError()
        if twins:
            if not (old['linked']==parts[OLDER][2]):
                raise AssertionError()
            if not (parts[OLDER][1].data()==parts[BUFFER][1].data()):
                raise AssertionError()
            print('distinct buffer copies',hex(OLDER),hex(BUFFER))
        if failure:
            if not (len(result[hex(PANIC)]['fields'])==8):
                raise AssertionError()
            err,=[m for m in result[hex(PANIC)]['fields'] if m['offset']==85]
            if not (err['node']==ERROR and err['linked']==parts[ERROR][2]):
                raise AssertionError()
            pc=parts[PANIC][2]
            body=bytes.fromhex(result[hex(PANIC)]['linked_hex'])
            wrong=body[:85]+struct.pack('<i',parts[OTHER][2]-pc-89)+body[89:]
            if not (c.dest(wrong,pc,85)==parts[OTHER][2]!=err['linked']):
                raise AssertionError()
            print('failure and release share',hex(ERROR),'distinct from',hex(OTHER))
        elif twins:
            # The two target error copies are distinct from the alternate here.
            # The cold failure closure still drops a different error copy.
            name,sec,pc=parts[PANIC]
            o,=[o for o,k,add,s in c.raw(objects[0],sec)['fields'] if TAGS[ERROR] in s]
            error=c.dest(timer.fetch(linked,pc,sec.data_size),pc,o)
            if not (error not in {parts[ERROR][2],parts[OTHER][2]}):
                raise AssertionError()
            if not (any(v['st_value']==error and v['st_size']==173 and TAGS[ERROR] in v.name
                       for v in symbols)):
                raise AssertionError()
            if not (c.dest(c.read(img,PANIC,103),PANIC,o)==ERROR):
                raise AssertionError()
            gaps[hex(PANIC)]['error_call']=(o,error,173,ERROR)
            print('open failure error mismatch',o,173,ends[ERROR]-ERROR)
        else:
            gaps[hex(OLDER)]=dict(end=ends[OLDER],linked=old['linked'],target=c.read(img,OLDER,133).hex(),
                                  also_called_as=BUFFER)
            print('buffer drop collision',hex(OLDER),hex(BUFFER))
        if not (parts[ERROR][2]!=parts[OTHER][2]):
            raise AssertionError()
        if not (parts[ERROR][1].data()==parts[OTHER][1].data()):
            raise AssertionError()
        for src in STREAM,BUFFER,FLUSH:
            f,=[f for f in result[hex(src)]['fields'] if f['node'] in (ERROR,OTHER)]
            wrong=OTHER if f['node']==ERROR else ERROR
            if not (f['linked']!=parts[wrong][2] and parts[wrong][0]!=f['symbol'].removeprefix('.text.')):
                raise AssertionError()
    for a in ((CTOR,) if split else (CTOR,OPEN,ERROR,OTHER)):
        key=ERROR if a==OTHER else a
        name,sec,pc=parts[key]
        n=ends[a]-a
        print('boundary',hex(a),n,sec.data_size)
        gaps[hex(a)]=dict(end=ends[a],symbol=name,linked=pc,source=sec.data().hex(),
                          target=c.read(img,a,n).hex(),fields=c.raw(objects[units[key]],sec)['fields'])
    if not split:
        if not (gaps[hex(ERROR)]['linked']==gaps[hex(OTHER)]['linked']):
            raise AssertionError()
    return dict(target=c.SHA,matched=result,boundaries=gaps,constructor_fields=fields,
                slots=LOCAL,imports=IMPORTS,data={k:[v.decode(),i,j] for k,(v,i,j) in DATA.items()})


if __name__=='__main__':
    failure='--failure' in sys.argv
    twins=failure or '--twins' in sys.argv
    split=twins or '--split' in sys.argv
    report=main(Path(sys.argv[1]),split,twins,failure)
    path=Path(__file__).with_name('failure.json' if failure else 'twins.json' if twins else 'split.json' if split else 'link.json')
    data=json.dumps(report,sort_keys=True,indent=2)+'\n'
    if '--write' in sys.argv:
        path.write_text(data)
    if not (path.read_text()==data):
        raise AssertionError()
