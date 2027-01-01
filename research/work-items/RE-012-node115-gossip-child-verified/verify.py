"""Check listener ownership, exact helper extents and two independent offline clients."""
from pathlib import Path
import argparse
import importlib.util
import json
import re
import struct

from flow import HERE, ROOT, LABEL, CLAIM, RELEASE, MEMBER, MARK, x, require
from check_listener import replay, controls, boundaries
from byte_progress import digest
from elf_index import sections

spec=importlib.util.spec_from_file_location('bounds', HERE.parent/'RE-012-node115-cli-result-boundaries/verify.py')
cli=importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)
TREE,RING = 0x4c42ed0,0x57fafd0
N = 'library/alloc/src/collections/btree/node.rs'
LOCS = {0x649a558:(N,1232,35),0x649a570:(N,1299,36),0x649a588:(N,1027,9),
        0x649a540:(N,1876,5),0x649a4f8:(N,240,77),0x649a4c8:(N,694,9),
        0x649a4e0:(N,698,9),0x649a498:('library/alloc/src/collections/btree/map/entry.rs',416,46)}
LITERALS = {0x913461:b'assertion failed: edge.height == self.node.height - 1',
            0x9133ab:b'assertion failed: edge.height == self.height - 1',
            0x913439:b'assertion failed: src.len() == dst.len()',
            0x4585c0:b'assertion failed: idx < CAPACITY',0x919921:LABEL,
            0x6050f0:b'\1',0x4376fd:b'\0',0x93ed53:b'gossip',0x93eca8:b'validator',
            0x449e1c:b'\xc0\x0c_connections\0',0x449faf:b'\tnode_logs\xc0\x01/\xc0\0'}
SLOTS = {0x64e7310:0x5b56320,0x64e7358:0x5a70f30,0x64e7430:0x5a62220,
         0x64e7338:CLAIM,0x64e7340:MARK,0x64e7328:0x4fac6a0,0x64ebae0:0x4f3fd80,
         0x64df480:0x6355830,0x64df4a0:0x635de30,0x64df490:0x141e251,0x64df570:0x16817e0,
         0x64df730:0x1680e60,0x64df830:0x1680c10,0x64e0990:0x1629690,0x64ebfb0:0x5a5dbc0}
DIRECT = {0x2aec62d:0x2ad4dc0,0x2aec645:0x2ad5020,0x2cb7c4d:0x2ad4dc0,0x2cb7c65:0x2ad5020,
          0x2aed23e:0x2ad5280,0x2cb885e:0x2ad5280,0x2ad028b:0x2ae0920,0x2ad42b3:0x2ae0920,
          0x4fac4c0:0x4e40010,0x4e40175:0x50e9340,0x50e9474:0x5a2ff40,0x50e9585:0x14c37f0,
          0x4fac5fa:RING,0x4fac8d2:RING,0x4dcd06c:RING,0x51f3e71:TREE,
          0x4fac740:0x4dccf20,0x4fac74a:0x4da6c80,0x4fb530f:0x4dccf20,
          0x4fb539e:0x4da86a0,0x4da6cd6:0x51f3e20,0x4da6d12:0x57ec1b0,0x5a5dc0e:MEMBER}
INDIRECT = {0x2aec0e2:0x64e7430,0x2cb7702:0x64e7430,0x2ad4ea6:0x64e7358,0x2ad5106:0x64e7358,
            0x2ace0be:0x64e7338,0x2ad20da:0x64e7338,0x2ad032c:0x64e7340,0x2ad4354:0x64e7340,
            0x4e40034:0x64e0990,0x515601b:0x64ebae0}
BLOCKS = [(0x5a62679,0x5a62690),(0x2aec0e2,0x2aec106),(0x2aec61f,0x2aec64a),
          (0x2aec794,0x2aec824),(0x2aec844,0x2aec866),(0x2aec9de,0x2aeca65),
          (0x2aed0c4,0x2aed0e3),(0x2aed21e,0x2aed243),(0x2cb7702,0x2cb7726),
          (0x2cb7c3f,0x2cb7c6a),(0x2cb7db4,0x2cb7e44),(0x2cb7e64,0x2cb7e86),
          (0x2cb7ffe,0x2cb8085),(0x2cb86e4,0x2cb8703),(0x2cb883e,0x2cb8863),
          (0x2ad50ae,0x2ad510c),(0x2ad517b,0x2ad518a),(0x2ad52b2,0x2ad52c0),
          (0x2ad52e7,0x2ad52fb),(0x2ad537e,0x2ad53a6),(0x2ad544e,0x2ad5499),
          (0x2ad6a6c,0x2ad6aa9),(0x2ad6b98,0x2ad6bd9),(0x2ad6c5e,0x2ad6c75),
          (0x2ad6cef,0x2ad6d23),(0x2ad6d5e,0x2ad6d9d),(0x2ad20a7,0x2ad2108),
          (0x2ad254a,0x2ad25ee),(0x2ad2678,0x2ad26c8),(0x2acf35e,0x2acf3df),
          (0x2ad332b,0x2ad33ac),(0x2ad0245,0x2ad034e),(0x2ad426d,0x2ad4376)]

MOVE,COPY,MALLOC,FREE,BOUNDS,PANIC,OOM,UNWRAP,RESUME = (
    0x64df568,0x64df508,0x64df480,0x64df4a0,0x64df570,0x64df730,0x64df490,0x64df830,0x63f0a50)
HELPERS = {MOVE:'memmove',COPY:'memcpy',MALLOC:'_rjem_malloc',FREE:'_rjem_sdallocx',
           BOUNDS:'slice_index_fail',PANIC:'panicking5panic',OOM:'handle_alloc_error',
           UNWRAP:'unwrap_failed',RESUME:'_Unwind_Resume'}
FIELDS = {RING:{}, TREE:{
    182:MOVE,228:MOVE,350:MALLOC,509:COPY,638:MOVE,983:MALLOC,1136:COPY,1161:COPY,1239:COPY,
    1378:MOVE,1425:MOVE,1484:MOVE,1818:MALLOC,2080:MOVE,2127:MOVE,2187:MOVE,2519:0x649a558,
    2535:BOUNDS,2547:0x649a570,2563:BOUNDS,2575:0x913461,2582:0x649a588,2593:PANIC,
    2609:OOM,2616:0x913439,2623:0x649a540,2634:PANIC,2643:0x649a558,2659:BOUNDS,2677:OOM,
    2684:0x649a498,2690:UNWRAP,2706:OOM,2715:0x649a4f8,2721:UNWRAP,2730:0x9133ab,
    2737:0x649a4c8,2748:PANIC,2755:0x4585c0,2762:0x649a4e0,2773:PANIC,2789:FREE,2824:FREE,
    2832:RESUME}}


LEGACY_HASH = re.compile(r'17h[0-9a-f]{16}E$')


def stable(name):
    """Drop the legacy symbol hash, which follows crate metadata rather than the body."""
    return LEGACY_HASH.sub('', name)


def definitions(objects, caller, label):
    """Body and relocation rows of each FUNC named label, from the caller's object first."""
    own = [(b, f) for ns, b, f in caller.funcs if label in ns]
    return own or [(b, f) for o in objects for ns, b, f in o.funcs if label in ns]


def context(im):
    rel=im.relative()
    for slot,target in SLOTS.items():
        require(rel[slot]==target,f'slot {slot:#x}')
    for pos,value in LOCS.items():
        require(im.location(pos,rel)==value,'node location')
    for pos,value in LITERALS.items():
        require(cli.read(im,pos,len(value))==value,'literal')
    for op,edges in [(b'\xe8',DIRECT),(b'\xff\x15',INDIRECT)]:
        for pos,target in edges.items():
            code=cli.read(im,pos,len(op)+4)
            require(code.startswith(op) and cli.rel32(code,pos,len(op))==target,f'call {pos:#x}')
    for addr in (MOVE,COPY):
        require(cli.imported(im,addr,'.rela.dyn',6)==HELPERS[addr],'dynamic import')
    code=cli.read(im,RESUME,6)
    slot=cli.rel32(code,RESUME,2)
    require(code[:2]==b'\xff\x25' and cli.imported(im,slot,'.rela.plt',7)==HELPERS[RESUME],'resume')
    return dict(blocks={hex(a):cli.read(im,a,b-a).hex() for a,b in BLOCKS},
                calls={hex(k):hex(v) for k,v in {**DIRECT,**INDIRECT}.items()},
                slots={hex(k):hex(v) for k,v in SLOTS.items()})


def compiled(im,root):
    """Select each search body and its callers by function-body identity.

    Symbol hashes, anonymous CGU labels and ThinLTO suffixes follow crate
    metadata, and LLVM may merge the two binary-search monomorphizations
    under either alias. The records therefore name functions without the
    legacy hash, bind each caller field to a FUNC with the matched body,
    and describe data operands by their verified content.
    """
    records,raw,other = [],bytearray(),[]
    objects=[cli.Object(f.read_bytes()) for f in sorted((root/'child-4').glob('probe.probe.*rcgu.o'))]
    for start,targets in FIELDS.items():
        _,end=im.exact_fde(start)
        match='insert_recursing' if start==TREE else 'binary_search_by'
        found=[(o,ns,b,f) for o in objects for ns,b,f in o.funcs
               if len(b)==end-start and any(match in n for n in ns)]
        require(found and len({(b,tuple(f)) for _,_,b,f in found})==1,'one candidate body')
        obj,aliases,body,rows=found[0]
        callers = [('child_get',186),('5entry17h',627)] if start==RING else [('12insert_entry',82)]
        refs=[]
        for token,off in callers:
            (caller,name),=[(o,n) for o in objects for ns,b,_ in o.funcs for n in ns if token in n]
            kind,delta,target,_,_=caller.function(name)[2][off]
            require(kind==4 and delta==-4,'caller relocation')
            bodies=definitions(objects,caller,target)
            require(bodies and all(d==(body,rows) for d in bodies),'caller target body')
            refs.append(dict(caller=stable(name),offset=off,source=stable(target),
                             source_body_sha256=digest(body)))
        symbol=aliases[0]
        def kind(dest):
            return 2 if dest in LOCS or dest in LITERALS else 4 if dest==RESUME else 9
        fields={off:(kind(dest),dest) for off,dest in targets.items()}
        helpers={off:HELPERS[dest] for off,dest in targets.items() if dest in HELPERS}
        row,code=cli.compare_one(im,obj,symbol,start,fields,helpers)
        require(code==body,'selected body')
        row['symbol']=stable(row['symbol'])
        row["callers"]=refs
        refs=obj.function(symbol)[2]
        content={}
        for off,dest in targets.items():
            sec=refs[off][3]
            if dest in LITERALS:
                require(obj.data[sec]==LITERALS[dest],'source literal')
                content[off]='literal '+LITERALS[dest].decode('ascii','backslashreplace')
            if dest in LOCS:
                length,line,col=struct.unpack_from('<QII',obj.data[sec],8)
                k,disp,_,path,base=obj.refs(sec)[0]
                name=obj.data[path][base+disp:base+disp+length].decode()
                suffix,a,b=LOCS[dest]
                require(k==1 and name.endswith(suffix) and (line,col)==(a,b),'rebuild location')
                content[off]=f'location {suffix}:{line}:{col}'
        for binding in row['bindings']:
            binding['source']=content.get(binding['offset'],stable(binding['source']))
        row['source_offset']=len(raw)
        records.append(row)
        raw.extend(code)
    for obj in objects:
        for names,body,_ in obj.funcs:
            if any('l1_map' in n or n.startswith('child_') for n in names):
                other.append(dict(symbols=sorted({stable(n) for n in names}),bytes=len(body),raw=body.hex()))
    other.sort(key=lambda r:(r['symbols'],r['raw']))
    return records,raw,other


def binary_delta(clients):
    a,b=[p.read_bytes() for p in clients]
    require(len(a)==len(b),'client extent')
    diff=[i for i,(left,right) in enumerate(zip(a,b)) if left!=right]
    summary={}
    for sec in sections(a):
        n=sum(sec['offset']<=i<sec['offset']+sec['size'] for i in diff)
        if n:
            summary[sec['name']]=n
    require(set(summary)<={'.note.gnu.build-id','.strtab'} and sum(summary.values())==len(diff),
            'unexpected linked differences')
    return summary


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('dirs',type=Path,nargs=2)
    parser.add_argument('--write',action='store_true')
    args=parser.parse_args()
    clients=[root/'verified' for root in args.dirs]
    for path in clients:
        require(path.resolve().is_relative_to(ROOT/'work'),'offline client directory')
    require(not clients[0].samefile(clients[1]),'duplicate client')
    im=x.load_image()
    proof=context(im)
    records,raw,other=compiled(im,args.dirs[0])
    require((records,raw,other)==compiled(im,args.dirs[1]),'compiled drift')
    edge=boundaries(im)
    delta=binary_delta(clients)
    info,tsv,reference,m=replay(im,clients)
    mutations=controls(im,reference)
    fdes=[]
    entered={im.fde(pc)[0] for pc in m.seen}
    require({0x2accee0,0x2ad0db0,MARK,RELEASE,MEMBER,CLAIM,0x4dccf20,TREE,RING,0x5155ec0,
             0x50e9340,0x4da86a0,0x5aaa810}<=entered,'required path')
    starts=entered|{im.fde(pc)[0] for pc in {**DIRECT,**INDIRECT}}|{0x5b56320,0x5a70f30,0x2ad6560,
                0x5a62220,0x2ae0920,0x2ad5280}
    for pc in sorted(starts):
        _,end=im.exact_fde(pc)
        fdes.append(dict(start=hex(pc),end=hex(end),file_offset=im.offset(pc),entered=pc in entered,
                         sha256=digest(cli.read(im,pc,end-pc))))
    info.update(target_sha256=x.SHA256,windows=len(records),bytes=len(raw),controls=len(mutations),
                field_bytes=sum(4*len(r['relocations']) for r in records),boundaries=len(edge),entered=len(entered))
    packet=dict(**info,records=records,**proof,fdes=fdes,edits=mutations,limits=edge,other_helpers=other)
    for name,data in [('records.json',json.dumps(packet,indent=2, sort_keys=True)+'\n'),('rebuilt.hex',raw.hex()+'\n'),
                      ('cases.tsv',tsv)]:
        if args.write:
            (HERE/name).write_text(data)
        require((HERE/name).read_text()==data,f'drift {name}')
    print(json.dumps(dict(**info,client_difference=delta),sort_keys=True))


if __name__=='__main__':
    main()
