"""Pin RE-012's setter, initialization variants, flag matrix and mutation controls."""
import hashlib
import json
import struct
import sys

from setter import HERE, SETTER, RPC, LOOKUP, NIL, Setter, x, require

DIGEST = hashlib.sha256
SLOTS = {0x64e7428:SETTER,0x64e0f98:0x1546700,0x64e0fa0:0x1546000,
         0x64e0f88:0x64ffe50,0x64df6b8:0x1680e80,0x64df6e8:0x141e3a0,
         0x64e1058:LOOKUP,0x64ebc10:0x5a8e530,0x64df480:0x6355830,0x64df4a0:0x635de30,
         0x64e0918:0x64f06c0}
CALLS = {0x51d04b1:0x57c4420,0x51d04c0:0x4e33ef0,0x51d04e1:0x57c5cf0,
         0x51d04f9:RPC,0x5b57a26:0x57c58d0,0x5b57a3b:0x57c6110}
MODES = {NIL:'plain',0:'batch',NIL+2:'stream'}


def bits(value):
    return [(value>>i)&1 for i in range(13)]


def probe(machine,word):
    flags = bits(word)
    aws = [5,18,17,33][(word>>3)&3]
    user = [None,b'',b'account',b'false'][(word>>1)&3]
    buckets = {2:b'abc',3:b''} if word&8 else {2:b''}
    return machine.apply(flags,user,aws,buckets,word%5==0)


def call_matrix(machine):
    digest = DIGEST()
    sample = {}
    lines = ['flags\tstreams\tmode\trpc\tuser\taws\tflush_start\tflush_end\tbucket\tsamplers']
    counts = dict(accepted=0,conflict=0,rpc=0,clearing=0,samplers=0,bucket=0)
    subset = set()
    for mask in range(128):
        for mode in range(4):
            subset.add((mask<<1)|(mode<<9)|(mask&1)|((mask&2)<<7)|((mask&12)<<9))
    require(len(subset)==512,'selected combinations')
    for word in range(8192):
        row = probe(machine,word)
        digest.update(json.dumps(row,separators=(',',':'), sort_keys=True).encode()+b'\n')
        if word in (0,5,256,0x9ff,0x11ff,0x1bff,0x1dff,0x1fff):
            sample[hex(word)] = row
        if 'error' in row:
            counts['conflict'] += 1
            if word in subset:
                lines.append(f"{word}\t-\tconflict\t-\t-\t-\t{int(word%5==0)}\t{row['flush']}\t-\t-")
            continue
        counts['accepted'] += 1
        counts['rpc'] += bool(row['columns'])
        counts['clearing'] += row['clearing'] is not None
        counts['samplers'] += row['samplers'][0]
        counts['bucket'] += row['bucket']
        require(row['columns'] in ([],[23,21,22]) and row['evm']==['evm_block_and_receipts',1],'EVM')
        require(row['samplers'][0]==row['samplers'][1],'paired samplers')
        require(row['flush']==int(word%5==0 or word&256!=0),'one way')
        require(all(flush==1 for _,_,flush,_ in row['writers']),'flush opt-in')
        user = row['clearing']
        require(user is None or user[1:]==['dex_user_clearinghouse_states',0],'plain hourly')
        modes = {MODES[mode] for _,_,_,mode in row['writers']}
        require(len(modes)<=1,'writer modes')
        if word in subset:
            aws = [5,18,17,33][(word>>3)&3]
            fields = [word,','.join(row['names']),next(iter(modes),'-'),int(bool(row['columns'])),
                      '-' if user is None else user[0],aws,int(word%5==0),row['flush'],row['bucket'],
                      int(row['samplers'][0])]
            lines.append('\t'.join(map(str,fields)))
    require(counts['conflict']==2048 and counts['accepted']==6144 and len(lines)==513,'matrix')
    table = ('\n'.join(lines)+'\n').encode()
    if sys.argv[1:]==['--write']:
        (HERE/'writers.tsv').write_bytes(table)
    require((HERE/'writers.tsv').read_bytes()==table,'writer cases')
    return dict(counts=counts,sha256=digest.hexdigest(),sample=sample,tsv=DIGEST(table).hexdigest())


def maps(machine):
    gates = {}
    for table in (None,{}, {0:b'other'}, {2:b''}, {3:b'x'}, {2:b'a',3:b''},
                  {1:b'1',2:b'2',3:b'3',4:b'4'}):
        enabled = [aws for aws in range(79) if machine.apply(bits(0),None,aws,table)['bucket']]
        gates[str(None if table is None else list(table))] = enabled
    return gates


def controls(im):
    entries = [
        (0x51cf3e9,1,0,256),(0x51cf3fc,0x85,0x84,0x202),
        (0x51cf4d3,0x84,0x85,0),(0x51cf3f8,1,2,0x206),
        (0x51d0494,0x84,0x85,0),(0x51d06df,0x85,0x84,128),
        (0x51d085b,0x74,0x75,0),(0x51d08d8,0x75,0x74,2),
        (0x51d0a85,0x95,0x94,0),(0x154aa1f,5,4,0),
        (0x154aa24,18,17,8),(0x154aa2c,3,4,8)]
    entries.extend((pc+7,1,0,254) for pc in [0x51cf6ab,0x51cf8f2,0x51cfb96,0x51cfd7b,
                    0x51cffb3,0x51d01e4,0x51d0412,0x51d0670,0x51d0714])
    entries.append((0x5b57a88,1,0,2048))
    results = {}
    normal = Setter(im)
    for addr,old,new,word in entries:
        require(im.blob[im.offset(addr)]==old,hex(addr))
        a = probe(normal,word)
        b = probe(Setter(im,{addr:new}),word)
        require(a!=b,f'control {addr:#x}')
        results[hex(addr)] = dict(old=old,new=new,flags=word,
                                  changes={k:[a.get(k),b.get(k)] for k in sorted(a.keys()|b.keys())
                                           if a.get(k)!=b.get(k)})
    return results


def evidence(im):
    rel = im.relative()
    require(im.location(0x64a3660,rel)==('node/src/aux.rs',262,13),'conflict Location')
    require(all(rel[k]==v for k,v in SLOTS.items()),'GOT')
    def read(pc,n):
        return im.blob[im.offset(pc):im.offset(pc)+n]
    for pc,dst in CALLS.items():
        require(read(pc,5)==b'\xe8'+struct.pack('<i',dst-pc-5),'RPC calls')
    for pc in (0x2aec025,0x2cb7645):
        require(read(pc,6)==b'\xff\x15'+struct.pack('<i',0x64e7428-pc-6),'pollers')
    machine = Setter(im)
    mutations = controls(im)
    gates = maps(machine)
    matrix = call_matrix(machine)
    fdes = {}
    for a in sorted({SETTER,RPC,LOOKUP,*CALLS.values(),0x1546700,0x1546000,0x1680e80}):
        _,b = im.exact_fde(a)
        fdes[hex(a)] = dict(end=hex(b),size=b-a,sha256=DIGEST(read(a,b-a)).hexdigest(),
                            file_offset=im.offset(a),visited=sum(a<=v<b for v in machine.seen))
    return dict(target_sha256=x.SHA256,slots={hex(k):hex(v) for k,v in SLOTS.items()},
                direct={hex(k):hex(v) for k,v in CALLS.items()},fdes=fdes,
                config=hex(rel[0x64e0b40]),templates={hex(p):read(p,n).hex() for p,n in
                [(0x4415a7,13),(0x44aec9,12),(0x91fd5f,57)]},controls=mutations,
                matrix=matrix,configured=gates,steps=machine.steps,visited=len(machine.seen))


if __name__=='__main__':
    result = evidence(x.load_image())
    path = HERE/'records.json'
    output = json.dumps(result,indent=2, sort_keys=True)+'\n'
    if sys.argv[1:]==['--write']:
        path.write_text(output)
    require(path.read_text()==output,'evidence')
    print(x.SHA256,result['matrix']['counts'])
    print(result['configured'])
    print('controls',len(result['controls']),'steps',result['steps'],'visited',result['visited'])

