"""RE-012. Bind #115 child status snapshots, serialization and RPC output."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

from child import HERE, LABEL, POLL, STATUS, x, require
from compare import replay
from byte_progress import digest
from publication import ROOT

spec = importlib.util.spec_from_file_location(
    'boundaries', HERE.parent/'RE-012-node115-cli-result-boundaries/verify.py')
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)

SLOTS = {0x64b8500:0x5a5c3f0,0x64b8518:0x5a5e290,0x64b8580:0x5a56fa0,0x64b8598:POLL,
         0x64ebfb0:0x5a5dbc0,0x64e7358:0x5a70f30,0x64e0f98:0x1546700,0x64e0fa0:0x1546000,
         0x64e13a0:0x5cf2150,0x64e0858:0x5cf2d30,0x64df830:0x1680c10,0x64e0b08:0x5c54800,
         0x64e0990:0x1629690,0x64df480:0x6355830,0x64df4a0:0x635de30}
CALLS = {0x5a625a2:0x15d6730,0x5a6264e:0x15d6730,0x5a61eab:0x5a2f550,0x5a2f59e:0x5a2f760,
         0x5a5dbe9:0x4fac310,0x5a61f08:0x4fac310,0x5a61f23:0x4e06b40,0x4e06cc9:0x4e56dc0,
         0x5a6200a:0x4e3f760,0x4e3f8c5:0x50e7c90,0x50e7e86:0x50457f0,0x50e7fa0:0x14c37f0,
         0x5045962:0x5135900,0x5045995:0x5a2ff40,0x50459c8:STATUS,0x5045a53:0x5135900,
         0x5045ab0:0x5a2ff40,0x5045ae7:STATUS,0x5a2ffd0:0x50a2ad0,
         0x5aaa87a:0x5200490,0x5aaa95f:0x58272e0}
INDIRECT = {0x5a623a0:0x64e7358,0x5a70fce:0x64e0f98,0x5a70fdc:0x64e0fa0,
            0x5a61539:0x64ebfb0,0x5a2f8f0:0x64e13a0,0x5a2f980:0x64e0858,0x4e3f784:0x64e0990}
NAV = 'library/alloc/src/collections/btree/navigate.rs'
LOCS = {0x64a3718:(NAV,534,47),0x64a2068:(NAV,161,36),
        0x64b85a0:('node/src/gossip_rpc.rs',62,54),0x64b81a8:('base/src/lu.rs',75,5)}
LITERALS = {0x93ab71:b'gossip rpc status',0x93ab05:b'gossip rpc request handler',
            0x93ab32:b'gossip_rpc',0x449faf:b'\tnode_logs\xc0\x01/\xc0\0',
            0x93ab82:LABEL,0x93a200:b'Ip',0x4596d8:b'verified',0x451d50:b'connection_count',
            0x91b2fc:''.join(f'{i:02}' for i in range(100)).encode()}

def evidence(im):
    rel = im.relative()
    for slot,dst in SLOTS.items():
        require(rel[slot]==dst, 'pointer')
    for pos,size in [(0x64b8500,0xa50),(0x64b8580,0xd0)]:
        require(struct.unpack('<QQ',cli.read(im,pos+8,16))==(size,8),'task size/alignment')
    for pos,loc in LOCS.items():
        require(im.location(pos,rel)==loc,'target source location')
    for pos,body in LITERALS.items():
        require(cli.read(im,pos,len(body))==body, f'literal {pos:#x}')
    require(cli.imported(im,0x64df508,'.rela.dyn',6)=='memcpy','import')
    for sites,op in [(CALLS,b'\xe8'),(INDIRECT,b'\xff\x15')]:
        for ip,dest in sites.items():
            b = cli.read(im,ip,4+len(op))
            require(b.startswith(op) and cli.rel32(b,ip,len(op))==dest,'call target')
    blocks = [(0x5a62307,0x5a623a6),(0x5a623da,0x5a62429),(0x5a62520,0x5a625a7),
              (0x5a625b1,0x5a62653),(0x5a70f3d,0x5a70fe2),(0x5a61503,0x5a6153f),
              (0x5a61fc8,0x5a6201f),(0x5a620fc,0x5a62111)]
    return dict(slots={hex(p):hex(d) for p,d in SLOTS.items()},
                calls={hex(p):hex(d) for p,d in {**CALLS,**INDIRECT}.items()},
                blocks={hex(p):cli.read(im,p,end-p).hex() for p,end in blocks})


TREE, IPV4, GROW = 0x5135900,0x50a2ad0,0x5963a10
FIELDS = {TREE:{521:0x64a3718,527:0x64df830,536:0x64a2068,542:0x64df830},
          IPV4:{83:0x91b2fc,112:0x91b2fc,169:0x50a3340,199:0x50a3340,228:0x50a3340,
                273:0x50a3510,339:GROW,372:GROW},
          STATUS:{62:0x4596d8,77:0x5079cc0,96:0x451d50,114:0x5077210,195:0x64e0b08,
                  235:GROW,271:GROW}}
HELPERS = {0x64df830:'unwrap_failed',0x50a3340:'format_u8',0x50a3510:'format_escaped_str_contents',
           0x5079cc0:'serialize_entry',0x5077210:'serialize_entry',0x64e0b08:'syntax',
           GROW:'do_reserve_and_handle'}


def compiled(im,root):
    def funcs(units, runtime=False):
        stem = 'probe.node_runtime-*' if runtime else 'probe.probe.*'
        for f in sorted((root/f'child-{units}').glob(stem+'.rcgu.o')):
            obj = cli.Object(f.read_bytes())
            for ns,b,_ in obj.funcs:
                for n in ns:
                    yield obj,n,b
    groups = {i:list(funcs(i)) for i in [3,4]}
    # Resolve the compact formatter from the enum caller. The pretty
    # specialization has the same length and different helper bindings.
    (owner,key,_), = [r for r in groups[4] if 'RootNodeIp' in r[1] and len(r[2])==368]
    refs = owner.function(key)[2]
    ip = refs[145][2]
    require('Ipv4Addr' in ip and refs[145][:2]==(4,-4),'IP call')
    names = {TREE:'btree..map..Iter',IPV4:ip,STATUS:'PeerConnectionStatus'}
    joined = bytearray()
    records = []
    for start,targets in FIELDS.items():
        units = 3 if start==TREE else 4
        _,end = im.exact_fde(start)
        (obj,symbol,_), = [(o,n,b) for o,n,b in groups[units]
                           if len(b)==end-start and names[start] in n]
        def kind(v):
            return 2 if v in LITERALS or v in LOCS else 9 if v in SLOTS else 4
        fields = {off:(kind(v),v) for off,v in targets.items()}
        calls = {off:HELPERS[v] for off,v in targets.items() if v in HELPERS}
        row,code = cli.compare_one(im,obj,symbol,start,fields,calls)
        for off,dest in targets.items():
            sec = obj.function(symbol)[2][off][3]
            if dest in LITERALS:
                require(obj.data[sec].startswith(LITERALS[dest]),'source literal')
            if dest in LOCS:
                length,line,col = struct.unpack_from('<QII',obj.data[sec],8)
                k,delta,_,path,base = obj.refs(sec)[0]
                name = obj.data[path][base+delta:base+delta+length].decode()
                suffix,a,b = LOCS[dest]
                require(k==1 and (line,col)==(a,b) and name.endswith(suffix),'source location')
        row.update(source_offset=len(joined),units=units)
        records.append(row)
        joined.extend(code)
    unmatched = [dict(symbol=n,length=len(b),raw=b.hex()) for _,n,b in groups[4]+list(funcs(4,True))
                 if n==key or 'equal_rows' in n or 'ChildPeerStatuses' in n or 'collect_seq' in n]
    return records,joined,unmatched


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs',type=Path,nargs=2)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    clients = [d/'child_status' for d in args.dirs]
    for path in clients:
        require(path.resolve().is_relative_to(ROOT/'work'),'offline build directory')
    require(not clients[0].samefile(clients[1]),'duplicate client')
    im = x.load_image()
    proof = evidence(im)
    records,raw,other = compiled(im,args.dirs[0])
    require((records,raw,other)==compiled(im,args.dirs[1]),'build drift')
    info,edits,tsv,m = replay(im,clients)
    fdes = []
    entered = {im.fde(pc)[0] for pc in m.seen}
    require({TREE,IPV4,STATUS,0x5aaa630,0x5200490,0x4e56dc0}<=entered,'missing evaluation')
    for pc in sorted(entered | {0x5a62220,0x5a70f30,0x5a5e290,0x5a60a50,0x14c37f0}):
        _,end = im.exact_fde(pc)
        fdes.append(dict(start=hex(pc),end=hex(end),file_offset=im.offset(pc),visited=pc in entered,
                         sha256=digest(cli.read(im,pc,end-pc))))
    info.update(target_sha256=x.SHA256,windows=len(records),bytes=len(raw),
                field_bytes=sum(4*len(r['relocations']) for r in records),entered=len(entered))
    packet = dict(**info,records=records,**proof,fdes=fdes,controls=edits,other_helpers=other)
    for name,data in [('records.json',json.dumps(packet,indent=2, sort_keys=True)+'\n'),('rebuilt.hex',raw.hex()+'\n'),
                      ('cases.tsv',tsv)]:
        if args.write:
            (HERE/name).write_text(data)
        require((HERE/name).read_text()==data,f'drift {name}')
    print(json.dumps(info,sort_keys=True))


if __name__=='__main__':
    main()
