"""RE-001. Rebuild the named Tokio handoff and check the #115 tracing and reporting edges."""
import argparse
from copy import copy
import json
from pathlib import Path
import runpy
import struct

HERE = Path(__file__).resolve().parent
worker = runpy.run_path(str(HERE.parent / 'RE-001-node115-foundation-worker/verify.py'))
from bole_rate115 import SHA256, load_image
from byte_progress import require, summarize

cal, read, symbol, functions, pointers = (worker[k] for k in ('cal','read','symbol','functions','pointers'))
HANDOFF, TYPED, TRACED, SPAN, INNER = 0x15d6730,0x15d8e50,0x15dbdd0,0x15dd4a0,0x15df160
REPORT, VALUE, CALLSITE, META, FIELDS, TABLE = 0x64013f0,0x6401428,0x64f03e0,0x6401378,0x6401338,0x6401348
METHODS = {
    HANDOFF: ('worker7handoff17h','launch named worker and exit watcher',None),
    TYPED: ('254drop_in_place$LT$alloc..boxed..Box$LT$sched..worker..handoff','release typed callback box','rust-core'),
    TRACED: ('202drop_in_place$LT$tracing..instrument','release handoff traced task','rust-core'),
    SPAN: ('40drop_in_place$LT$tracing..span..Span','release handoff span','rust-core'),
    INNER: ('69drop_in_place$LT$core..option..Option$LT$tracing..span','release handoff span inner','rust-core'),
}
GOT = {
    **{a:worker['GOT'][a] for a in (0x64df480,0x64df490,0x64df498,0x64df4a0,0x64df4c0,0x64df6e8,0x64df850)},
    0x64df748:(0x64fee60,'metadata9MAX_LEVEL'), 0x64df760:(0x5cffdc0,'12__is_enabled'),
    0x64df768:(0x5d000d0,'DefaultCallsite8register'), 0x64df770:(0x1680bd0,'13expect_failed'),
}
EXTERNAL = {
    0x5cffa10:'dispatcher11get_default',0x15d60b0:'supervision7crasher',
    0x15c94a0:'tokio4task5spawn5spawn',0x15ca2d0:'tokio4task5spawn5spawn',
    0x15ced30:'StringNtNtCsgEmfK2I1SDS_4core3fmt7Display',0x14fb5f0:'tracing10instrument',
    0x15e0740:'229drop_in_place$LT$sched..worker..handoff',0x15eddf0:'106drop_in_place$LT$alloc..sync..ArcInner',
    0x15dacd0:'161drop_in_place$LT$core..pin..Pin',0x15db990:'178drop_in_place$LT$alloc..boxed..Box',
    0x15dfc00:'78drop_in_place$LT$tokio..sync..oneshot..Sender',
    0x15dff30:'80drop_in_place$LT$tokio..sync..oneshot..Receiver',
}
LITERALS = {0x469bfb:b'tokio_spawn_forever',0x43464e:worker['DATA'][0x43464e],
            0x469b92:b'FieldSet corrupted (this is a bug)'}
LOCATIONS = {0x64012a0:(368,9),0x6401410:(247,13)}
LINKS = {CALLSITE:META,META+16:0x469bfb,META+32:0x458e20,META+48:FIELDS,META+64:CALLSITE,
         META+72:TABLE,META+80:0x458e20,META+96:0x469c1a,FIELDS:0x469c0e}


def metadata(im,b,site,roots):
    def links(sc,addr,offsets):
        result = {}
        for p,k,d,(_,sec,v) in b.operands(sc):
            require(k==1 and im.relative()[addr+p]==LINKS[addr+p] and p not in result,'metadata edge')
            result[p] = (sec,v+d)
        require(list(result)==offsets,'metadata layout')
        return result

    def string(link,size):
        sec,off = link
        require(off>=0 and off+size<=len(b.data[sec]),'metadata string')
        return b.data[sec][off:off+size]

    require(b.data[site]==read(im,CALLSITE,24)==struct.pack('<3Q',0,0,255),'initial interest')
    sc,off = links(site,CALLSITE,[0])[0]
    require(off==0 and '__CALLSITE4META' in sc,'metadata symbol')
    fields = links(sc,META,[16,32,48,64,72,80,96])
    require(fields[64]==(site,0),'metadata backlink')
    def layout(line,module,path):
        return struct.pack('<QII13Q',2,1,line,0,19,0,8,0,1,0,0,0,module,0,path,2)
    require(read(im,META,120)==layout(247,8,14),'node metadata')
    name = string(fields[96],struct.unpack_from('<Q',b.data[sc],104)[0])
    require(name.endswith(b'/src/node115-base/src/worker.rs') and b.data[sc]==layout(380,13,len(name)),'source metadata')
    require(string(fields[16],19)==read(im,0x469bfb,19)==LITERALS[0x469bfb] and
            string(fields[32],8)==read(im,0x458e20,8)==b'base::lu','span name and target')
    require(string(fields[80],13)==b'sched::worker' and read(im,0x469c1a,14)==b'base/src/lu.rs','source paths')
    names,off = fields[48]
    require(off==0 and b.data[names]==read(im,FIELDS,16)==struct.pack('<QQ',0,12),'single field')
    field = links(names,FIELDS,[0])[0]
    require(string(field,12)==read(im,0x469c0e,12)==b'discriminant','field name')
    table,off = fields[72]
    require(off==0,'callsite table base')
    methods = pointers(im,b,table,TABLE,[0,24,8,0,0,0],
                       {24:(0x5d002e0,'set_interest'),32:(0x15e8de0,'8metadata'),40:(0x15d2240,'private_type_id')},roots)
    return dict(source=b.data[sc].hex(),target=read(im,META,120).hex(),methods=methods,
                links={hex(a):t for a,t in LINKS.items()},file=name.decode())


def bind(im,a,b,op,roots,sites):
    p,k,d,(n,s,v) = op
    dest = cal['disp'](im,a+p)
    label = n.removeprefix('.text.') if n==s and s.startswith('.text.') else symbol(b,n,s)
    item = dict(offset=p,destination=dest,symbol=label.split('.llvm.')[0])
    require(d==(-4 if dest!=CALLSITE+16 else 12),'operand addend')
    if (k,dest) in ((9,0x64df508),(4,0x63f0a50)):
        return worker['bind'](im,a,b,op,roots,{})
    if k==9:
        addr,marker = GOT[dest]
        require(im.relative()[dest]==addr and marker in label and roots.setdefault(addr,label)==label,'GOT')
        item['resolved'] = addr
    elif dest in METHODS:
        require(k==4 and roots[dest]==label,'local drop')
    elif dest in EXTERNAL:
        require(k==(2 if dest==0x15ced30 else 4) and EXTERNAL[dest] in label and
                roots.setdefault(dest,label)==label,'helper')
    else:
        require(k==2 and a==HANDOFF,'data')
        if dest in LITERALS:
            lit = LITERALS[dest]
            require(b.data[s][v:v+len(lit)]==read(im,dest,len(lit))==lit,'literal')
            item['literal'] = lit.hex()
        elif dest in LOCATIONS:
            loc = cal['location'](im,dest,b,s,v,{})
            require(im.location(dest,im.relative())==('base/src/lu.rs',*LOCATIONS[dest]) and
                    loc['source'][0]=='src/worker.rs','Location')
            item['location'] = loc
        elif dest in (CALLSITE,CALLSITE+16):
            require(v==0 and 'handoff10__CALLSITE' in s,'tracing site')
            sites.add(s)
        elif dest==VALUE:
            require(v==0,'field base')
            item['slots'] = pointers(im,b,s,dest,[0,16,8,0],{24:(0x15c0bc0,'Value')},roots)
        else:
            require(dest==REPORT and v==0,'callback base')
            item['slots'] = pointers(im,b,s,dest,[0,32,8,0],
                                     {0:(0x15e0740,'worker..handoff'),24:(0x15d8530,'vtable.shim')},roots)
    return item


def verify(im,index):
    roots,builds,sites = {},{},set()
    for a,(part,_,_) in METHODS.items():
        (n,obj,s), = [(n,b,s) for n,items in index.items() if part in n for b,s in items
                      if a==HANDOFF or b is builds[HANDOFF][0]]
        roots[a],builds[a] = n,(obj,s)
    records,rechecked,raw = [],[],bytearray()
    for a,(_,method,dep) in METHODS.items():
        b,s = builds[a]
        n = roots[a]
        row,body = cal['body_record'](im,a,n,{n:(b,s)})
        require(row['comparison']['relocation_qualified'],f'body {a:#x}')
        edges = [bind(im,a,b,op,roots,sites) for op in b.operands(s)]
        require(len(edges)==len(row['relocations']),'relocation count')
        (rechecked if a==TYPED else records).append(dict(**row,method=method,dependency=dep,
                                                        bindings=edges,source_offset=len(raw)))
        raw.extend(body)
    site, = sites
    context = metadata(im,builds[HANDOFF][0],site,roots)
    require(roots[0x15c94a0]!=roots[0x15ca2d0],'distinct outer tasks')
    gaps = []
    for a in (0x15c94a0,0x15ca2d0,0x15db990,0x15dacd0,0x15e0740,0x15eddf0,0x15dff30,0x15dfc00):
        items = index[roots[a]]
        (b,s), = items if len(items)==1 else [item for item in items if item[0] is builds[HANDOFF][0]]
        end = im.exact_fde(a)[1]
        body = b.data[s]
        require(len(body)!=end-a,'review helper')
        gaps.append(dict(start=a,end=end,symbol=roots[a],source_size=len(body),source_hex=body.hex(),
                         target_hex=read(im,a,end-a).hex(),operands=[[p,k,d] for p,k,d,_ in b.operands(s)]))
    return dict(target_sha256=SHA256,records=records,rechecked=rechecked,context=context,unmatched=gaps),raw


def controls(im,index,data):
    changed = copy(im)
    changed.blob = bytearray(im.blob)
    changed.relative_map = im.relative().copy()
    def reject(addr,indirect=False):
        buf,i = (changed.relative_map,addr) if indirect else (changed.blob,im.offset(addr))
        buf[i] ^= 1
        try:
            candidate,_ = verify(changed,index)
            require(candidate==data,'changed evidence')
        except (ValueError,KeyError):
            pass
        else:
            raise ValueError(f'accepted {addr:#x}')
        finally:
            buf[i] ^= 1

    rows = data['records']+data['rechecked']
    offsets = [r['start']+b['offset'] for r in rows for b in r['bindings']]
    for row in rows:
        reject(row['start'])
    for addr in offsets:
        reject(addr)
    slots = [*GOT,*LINKS,TABLE+24,TABLE+32,TABLE+40,VALUE+24,REPORT,REPORT+24,*LOCATIONS]
    for addr in slots:
        reject(addr,True)
    constants = [*LITERALS,0x458e20,0x469c0e,0x469c1a,FIELDS+8,CALLSITE+16,TABLE+8,VALUE+8,REPORT+8,
                 *(a+16 for a in LOCATIONS),*range(META,META+120,4)]
    for addr in constants:
        reject(addr)
    print(f"Rejected {len(rows)} body mutations, {len(offsets)} redirected fields, {len(slots)} slot changes "
          f"and {len(constants)} data changes.")


if __name__=='__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('out',type=Path)
    parser.add_argument('--save',action='store_true')
    args = parser.parse_args()
    im = load_image()
    index,_ = functions(args.out)
    data,raw = verify(im,index)
    controls(im,index,data)
    for name,content in [('records.json',json.dumps(data,indent=2, sort_keys=True)+'\n'),('rebuilt.hex',raw.hex()+'\n')]:
        path = HERE/name
        if args.save:
            path.write_text(content)
        else:
            require(path.read_text()==content,f'changed {name}')
    for dep in (False,True):
        print('Dependencies' if dep else 'Foundation',summarize(
            [r['comparison'] for r in data['records'] if bool(r['dependency'])==dep]))
    print('Rechecked',len(data['rechecked']))
    for gap in data['unmatched']:
        print('Unmatched',hex(gap['start']),gap['source_size'],gap['end']-gap['start'])
