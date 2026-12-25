"""Compare linker equivalence classes through six actual vtable slots."""
from hashlib import sha256
from pathlib import Path
import json
import runpy
import struct
import tempfile

here = Path(__file__).resolve().parent
src = here.parent/'gcc13-thread-dispatch'
b = runpy.run_path(str(src/'replay.py'))
run, node, layout, frames = (b[k] for k in ('run','node','layout','frames'))
lld = Path(run('rustc','--print','sysroot'))/'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'
providers = {'gold':['ld.gold'], 'lld':[lld,'-flavor','gnu']}
for tool in [['rustc'],['g++'],['nm'],['readelf'],*providers.values()]:
    print(run(*tool,'--version').splitlines()[0])
print('probe',sha256((src/'probe.cc').read_bytes()).hexdigest(),b['flags'])
slots = {}
for off in range(0x6be8,0x16a8b0,24):
    addr,kind,value = struct.unpack_from('<QQq',node,off)
    if kind==8 and addr in {r[3]+32 for r in layout}:
        assert addr not in slots
        slots[addr]=value
cases = []
for caller,_,_,vt,_,_,pc in layout:
    assert slots[vt+32]==pc
    table, = [x[2] for x in b['records'][caller]['builds'][0]['fields']
              if x[3]==vt and x[2].startswith('_ZTVNSt6thread')]
    sym = '_Z'+table[4:-1]+'6_M_runEv'
    end = int(frames[pc][1],16)
    raw = node[pc-4096:end-4096]
    assert len(raw)==int(frames[pc][2])
    if len(raw)==34:
        # Validate the receiver load and signed adjustment offsets independently.
        assert raw[11:19]==bytes.fromhex('488b7f1848037808')
    print('target',hex(vt+32),hex(pc),hex(end),sym,raw.hex())
    cases.append((table,sym,pc,raw))
assert len(set(slots.values()))==6 and len({x[3] for x in cases})==3


def compare(so,folded):
    symbols = {x[3]:(int(x[0],16),int(x[1],16)) for line in run('nm','-S',so).splitlines()
               if len(x:=line.split())==4}
    rels = {int(x[0],16):int(x[3],16) for line in run('readelf','-Wr',so).splitlines()
            if 'R_X86_64_RELATIVE' in line for x in [line.split()]}
    hdr, = [line.split(' .text ')[1].split() for line in run('readelf','-WS',so).splitlines()
            if ' .text ' in line]
    va,offset,size = [int(x,16) for x in hdr[1:4]]
    binary = so.read_bytes()
    edges = []
    for table,sym,pc,raw in cases:
        vt,extent = symbols[table]
        addr,length = symbols[sym]
        assert extent==40 and length==len(raw) and va<=addr<=va+size-length
        assert rels[vt+32]==addr and (rels[vt+32]^1)!=addr
        pos = addr-va+offset
        built = binary[pos:pos+length]
        assert built==raw and bytes([built[0]^1])+built[1:]!=raw
        print('linked',hex(vt+32),hex(addr),hex(pc),built.hex())
        edges.append((addr,pc,length))
    collisions = [(hex(p),hex(q)) for a,p,_ in edges for c,q,_ in edges if p<q and a==c]
    assert len(collisions)==(6 if folded else 0)
    unique = {a:n for a,_,n in edges}
    assert len(unique)==(3 if folded else 6)
    assert sum(unique.values())==(89 if folded else 191)
    print(json.dumps(dict(distinct=len(unique),unique_bytes=sum(unique.values()),
                          collapsed_target_pairs=collisions)))


with tempfile.TemporaryDirectory(dir='work') as tmp:
    obj,so = Path(tmp)/'states.o',Path(tmp)/'states.so'
    run('g++',*b['flags'],'-c',src/'probe.cc','-o',obj)
    print('object',sha256(obj.read_bytes()).hexdigest())
    assert '.llvm_addrsig' not in run('readelf','-WS',obj)
    for name,cmd in providers.items():
        for mode in ('none','safe','all'):
            opts = ['-shared','-Bsymbolic','--icf='+mode]
            run(*cmd,*opts,obj,'-o',so)
            print(name,opts,sha256(so.read_bytes()).hexdigest())
            compare(so,mode=='all' or (name=='gold' and mode=='safe'))
