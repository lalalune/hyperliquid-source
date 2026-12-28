"""Bind the #115 periodic state publisher to both offline rebuilds."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct

from publication import HERE,ROOT,ENTRY,COMPACT,PRETTY,Publication,SLOTS,x,require
from check_files import check
from byte_progress import digest

spec=importlib.util.spec_from_file_location('boundaries',HERE.parent/'RE-012-node115-cli-result-boundaries/verify.py')
cli=importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)

LITERALS={0x4504e0:b'hardfork_version',0x91f96f:b'initial_height',0x91f97d:b'height',
          0x91f983:b'scheduled_freeze_height',0x91f99a:b'consensus_time',0x91f9a8:b'wall_clock_time',
          0x91e3dc:b'}',0x91c251:b'internal error: entered unreachable code'}
LOCS={0x64a1eb8:(664,42),0x64a1ea0:(641,42),0x64a3b90:(2022,9),0x64a3b78:(2032,9)}
ENTRY_MAP='SerializeMap15serialize_entry'
TYPES={0x5076270:ENTRY_MAP,0x508f390:ENTRY_MAP,0x57a6f10:'core..fmt..Display',
       COMPACT:'VisorAbciState',PRETTY:'VisorAbciState',0x510d230:'serialize_key',
       0x520a2f0:'SerializeStruct$GT$3end'}
HELPERS={**TYPES,0x50a3510:'format_escaped_str_contents',0x4fcd860:'collect_str',
         0x4fcd720:'collect_str',0x5963a10:'do_reserve_and_handle',
         0x5077210:ENTRY_MAP,0x5088ed0:ENTRY_MAP,0x507d670:ENTRY_MAP,0x509b5b0:ENTRY_MAP,
         0x64df730:'panicking',0x64df520:'panic_const_add_overflow',0x64df848:'panic_const_sub_overflow',
         0x64df508:'memcpy',0x64e1158:'NaiveDate',0x64e1160:'NaiveTime',0x64e0b08:'syntax',
         0x5b2c010:'extend_from_slice'}
RESERVE=0x5963a10
FIELDS={
    0x5076270:{106:0x50a3510,193:0x4fcd860,215:0x91c251,222:0x64a1ea0,233:0x64df730,
               266:RESERVE,305:RESERVE,338:RESERVE,383:RESERVE},
    0x508f390:{16:0x510d230,87:0x4fcd720,113:0x91c251,120:0x64a1eb8,131:0x64df730,155:RESERVE},
    0x57a6f10:{21:0x64e1158,77:0x64e1160},
    COMPACT:{62:0x4504e0,77:0x5077210,108:0x91f96f,123:0x5077210,154:0x91f97d,
             169:0x5077210,196:0x91f983,214:0x5088ed0,241:0x91f99a,256:0x5076270,
             279:0x91f9a8,297:0x5076270,333:0x91e3dc,343:0x5b2c010,371:0x64e0b08,411:RESERVE},
    PRETTY:{87:0x4504e0,102:0x507d670,133:0x91f96f,148:0x507d670,179:0x91f97d,
            194:0x507d670,217:0x91f983,235:0x509b5b0,258:0x91f99a,273:0x508f390,
            296:0x91f9a8,314:0x508f390,329:0x520a2f0,357:0x64e0b08,397:RESERVE,
            416:0x64a3b90,422:0x64df520},
    0x510d230:{159:0x64df508,241:RESERVE,315:0x50a3510,361:0x91c251,368:0x64a1ea0,
               379:0x64df730,403:RESERVE,436:RESERVE,469:RESERVE,506:RESERVE},
    0x520a2f0:{124:0x64df508,189:RESERVE,271:RESERVE,304:RESERVE,320:0x64a3b78,326:0x64df848},
}


def evidence(im):
    rel=im.relative()
    slots={**SLOTS,0x64df848:0x1681e40,0x64b8b30:ENTRY,0x64b7f70:0x4564d0}
    for slot,dst in slots.items():
        require(rel[slot]==dst,'slot')
    for slot,name in [(0x64df508,'memcpy'),(0x64e11e8,'clock_nanosleep')]:
        require(cli.imported(im,slot,'.rela.dyn',6)==name,'import')
    require(im.location(0x64b8b38,rel)==('node/src/node.rs',914,42),'unwrap')
    for addr,value in LITERALS.items():
        require(cli.read(im,addr,len(value))==value,'literal')
    for addr,line in LOCS.items():
        name,a,b=im.location(addr,rel)
        require(name.endswith('serde_json/src/ser.rs') and (a,b)==line,'target location')
    machine=Publication(im)
    fdes=[]
    for start in sorted(machine.real|{ENTRY,0x57a6f10,0x15024a0,0x1546000,0x5648400}):
        _,end=im.exact_fde(start)
        fdes.append(dict(start=hex(start),end=hex(end),file_offset=im.offset(start),
                         sha256=digest(cli.read(im,start,end-start))))
    return dict(slots={hex(k):hex(v) for k,v in slots.items()},fdes=fdes)


def compiled(im,root):
    objs=[cli.Object(f.read_bytes()) for f in sorted((root/'state-cgus').glob('probe.probe.*.rcgu.o'))]
    joined=bytearray()
    records=[]
    for start,targets in FIELDS.items():
        _,end=im.exact_fde(start)
        (obj,symbol),=[(o,n) for o in objs for ns,b,_ in o.funcs for n in ns
                       if len(b)==end-start and TYPES[start] in n]
        kind=lambda v: 2 if v in LITERALS or v in LOCS else 9 if v>=0x6400000 else 4
        fields={off:(kind(dest),dest) for off,dest in targets.items()}
        functions={off:HELPERS[dest] for off,dest in targets.items() if dest in HELPERS}
        rec,code=cli.compare_one(im,obj,symbol,start,fields,functions)
        refs=obj.function(symbol)[2]
        for off,dest in targets.items():
            sec=refs[off][3]
            if dest in LITERALS:
                require(obj.data[sec]==LITERALS[dest],'literal bytes')
            if dest in LOCS:
                length,line,col=struct.unpack_from('<QII',obj.data[sec],8)
                k,delta,_,path,base=obj.refs(sec)[0]
                require(k==1 and (line,col)==LOCS[dest],'source location')
                name=obj.data[path][base+delta:base+delta+length].decode()
                require(name.endswith('serde_json-1.0.154/src/ser.rs'),'source location suffix')
        rec['source_offset']=len(joined)
        records.append(rec)
        joined.extend(code)
    by_pc={r['start']:r['symbol'] for r in records}
    for rec in records:
        for item in rec['bindings']:
            ptr=int(item['target'],16)
            if ptr in by_pc:
                require(item['source']==by_pc[ptr],'cross-object call')
    others=[]
    for obj in objs:
        for names,body,_ in obj.funcs:
            for name in names:
                if name in by_pc.values():
                    continue
                if any(t in name for t in ('VisorAbciState','serialize_entry','collect_str17h')):
                    others.append(dict(name=name,length=len(body),raw=body.hex()))
    return records,joined,others


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('dirs',type=Path,nargs=2)
    parser.add_argument('--write',action='store_true')
    args=parser.parse_args()
    a,b=args.dirs
    for root in args.dirs:
        require((root/'visor_publication').resolve().is_relative_to(ROOT/'work'),'offline client path')
    require(not (a/'visor_publication').samefile(b/'visor_publication'),'duplicate client')
    im=x.load_image()
    proof=evidence(im)
    records,raw,helpers=compiled(im,a)
    require((records,raw,helpers)==compiled(im,b),'compiled drift')
    result,traces,files=check(im,args.dirs)
    info=dict(target_sha256=x.SHA256,**result,windows=len(records),bytes=len(raw),
              field_bytes=sum(4*len(r['relocations']) for r in records))
    packet=dict(**info,records=records,**proof,**traces,other_helpers=helpers)
    for name,data in [('records.json',json.dumps(packet,indent=2)+'\n'),('rebuilt.hex',raw.hex()+'\n'),
                      ('cases.tsv',files)]:
        if args.write:
            (HERE/name).write_text(data, encoding="utf-8")
        require((HERE/name).read_text(encoding="utf-8")==data,f'drift {name}')
    print(json.dumps(info,sort_keys=True))


if __name__=='__main__':
    main()
