"""Bind both sampler Display implementations to their #115 users and data."""
import argparse
import importlib.util
import json
from pathlib import Path
import re
import struct

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('cli', HERE.parent/'RE-012-node115-cli-result-boundaries/verify.py')
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)
require, read, digest = cli.require, cli.read, cli.digest

L1, NUM, DEC = 0x41c9f80, 0x44e99a0, 0x46dd620
JUMPS, DIGITS, TEMPLATE = 0x7c6438, 0x46ea12, 0x43b857
ARMS = [(0x7c6fce,b'RecoveredSignerToUser'), (0x7c7001,b'Commit'),
        (0x7c6fed,b'DeliverSignedActions'), (0x4599d8,b'EndBlock'),
        (0x7c6fe3,b'BeginBlock'), (0x7c7007,b'RespHashCheck')]
ORDER = [0,4,2,3,1,5]
L1_KEY = 'steps..L1Step$u20$as$u20$core..fmt..Display'
NUM_KEY = 'steps..BeginBlockKey$u20$as$u20$core..fmt..Display'
REF_KEY = 'RF$T$u20$as$u20$core..fmt..Display'


def callers(im):
    rel = im.relative()
    pointers = {0x64ea680:L1, 0x64eaaf8:NUM}
    require({a:b for a,b in rel.items() if b in pointers.values()} == pointers, 'callback slots')
    slots = {**pointers,0x64df720:0x167fa70,0x64df6f0:0x1680500,0x64dfa00:0x167e9d0}
    require(all(rel[a]==b for a,b in slots.items()), 'helper slots')
    section = im.named['.text']
    start = section['address']
    data = read(im,start,section['size'])
    hits = {}
    for match in re.finditer(rb'(?=([\x48\x4c][\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]|\xff[\x15\x25]))',data):
        pos = match.start()
        dst = cli.rel32(data,start,pos+len(match[1]))
        if dst in pointers:
            hits[start+pos] = dst
    require(hits == {0x4da7fd1:0x64ea680,0x4da5de1:0x64eaaf8}, 'users')
    require([im.fde(pc)[0] for pc in sorted(hits)] == [0x4da5d60,0x4da7e20], 'host FDEs')
    return dict(slots={hex(a):hex(b) for a,b in slots.items()},
                loads={hex(pc):[hex(addr),read(im,pc,7).hex()] for pc,addr in hits.items()})


def compare(im,obj,key,start,bindings):
    dst = {offset:(kind,addr) for offset,(kind,addr,_) in bindings.items()}
    labels = {off:label for off,(_,_,label) in bindings.items()}
    row,raw = cli.compare_one(im,obj,key,start,dst,labels)
    patched = bytearray(raw)
    for offset,(_,addr) in dst.items():
        struct.pack_into('<i',patched,offset,addr-start-offset-4)
    require(patched==read(im,start,len(raw)),'unmasked after binding')
    row['bound_sha256'] = digest(patched)
    return row,raw


def string(im,obj,ref,addr,expected):
    _,_,_,name,value = ref
    require(obj.data[name][value:value+len(expected)]==expected==read(im,addr,len(expected)),
            'source and native literal')


def names(im,obj):
    sym,_,refs = obj.function(L1_KEY)
    section = refs[9][3]
    require(section=='.rodata.'+sym and obj.data[section]==bytes(24),'six table entries')
    hops = obj.refs(section)
    require(sorted(hops)==list(range(0,24,4)),'table relocation coverage')
    bindings = {9:(2,JUMPS,section)}
    offsets = []
    for i,(addr,text) in enumerate(ARMS):
        p = 25+21*i
        string(im,obj,refs[p],addr,text)
        bindings[p] = 2,addr,refs[p][2]
        bindings[p+14] = 9,0x64df720,'9Formatter9write_str'
        kind,disp,label,sec,value = hops[4*i]
        require(kind==2 and sec=='.text.'+sym and value==0,'table destination')
        offsets.append(disp-4*i)
    row,raw = compare(im,obj,L1_KEY,L1,bindings)
    require(offsets==[22+21*x for x in ORDER],'tag order')
    table = read(im,JUMPS,24)
    def bind(seq):
        return struct.pack('<6i',*(L1+x-JUMPS for x in seq))
    require(bind(offsets)==table,'table after binding')
    for i in range(6):
        bad = offsets.copy()
        bad[i] = offsets[(i+1)%6]
        require(bind(bad)!=table,'redirected arm')
    row.update(table=table.hex(),arm_offsets=offsets,table_controls=6,
               literals=[ARMS[i][1].decode() for i in ORDER])
    return row,raw


def number(im,obj):
    refs = obj.function(NUM_KEY)[2]
    string(im,obj,refs[38],TEMPLATE,b'\xc0\0')
    return compare(im,obj,NUM_KEY,NUM,{19:(2,DEC,REF_KEY),38:(2,TEMPLATE,refs[38][2]),
                                      49:(9,0x64df6f0,'core3fmt5write')})


def decimal(im,obj,core):
    symbol,_,refs = obj.function(REF_KEY)
    digits = refs[19][2]
    require(obj.function(NUM_KEY)[2][19][3]=='.text.'+symbol,'linked decimal')
    (_,section,value), = [s for s in core.symbols if s[0]==digits]
    string(im,core,(None,None,digits,section,value),DIGITS,
           ''.join(f'{i:02d}' for i in range(100)).encode())
    return compare(im,obj,REF_KEY,DEC,{19:(2,DIGITS,digits),239:(9,0x64dfa00,'12pad_integral')})


def mismatch(im,obj,key,start,size):
    symbol,body,refs = obj.function(key)
    a,end = im.exact_fde(start)
    require(len(body)==size!=end-a,'changed extent')
    return dict(symbol=symbol,start=a,target_size=end-a,source_size=size,raw=body.hex(),refs=refs)


def probe(im,root):
    path = root/'sampler'
    runtime, = path.glob('step_samplers.node_runtime-*.rcgu.o')
    core, = path.glob('step_samplers.core-*.rcgu.o')
    isolated = path/'steps.o'
    obj = cli.Object(isolated.read_bytes())
    integrated = cli.Object(runtime.read_bytes())
    deps = cli.Object(core.read_bytes())
    records,raw = [],bytearray()
    for row,body in [names(im,obj),number(im,integrated),decimal(im,integrated,deps)]:
        row['source_offset'] = len(raw)
        raw.extend(body)
        records.append(row)
    standalone,body = number(im,obj)
    require(body==raw[148:206],'numeric across profiles')
    misses = [mismatch(im,integrated,L1_KEY,L1,169),mismatch(im,obj,REF_KEY,DEC,9)]
    hashes = {f.name:digest(f.read_bytes()) for f in [isolated,runtime,core,path/'step_samplers']}
    return dict(records=records,isolated_number=standalone,extent_misses=misses,
                input_hashes=hashes),raw


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('roots',nargs=2,type=Path)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    require(args.roots[0].resolve()!=args.roots[1].resolve(),'distinct builds')
    im = cli.load_image()
    result,raw = probe(im,args.roots[0])
    require((result,raw)==probe(im,args.roots[1]),'two builds')
    result.update(callers(im),target_sha256=cli.SHA256)
    for name,data in [('windows.json',json.dumps(result,indent=2, sort_keys=True)+'\n'),('rebuilt.hex',raw.hex()+'\n')]:
        if args.write:
            (HERE/name).write_text(data)
        require((HERE/name).read_text()==data,name)
    print(cli.SHA256)
    for row in result['records']:
        print(hex(row['start']),row['end']-row['start'],len(row['relocations']),row['comparison'])
    for row in result['extent_misses']:
        print('extent mismatch',hex(row['start']),row['source_size'],row['target_size'])


if __name__=='__main__':
    main()
