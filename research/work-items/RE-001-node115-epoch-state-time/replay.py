"""Follow Staking calls to the defaulted EpochState reader and its sequence visitor."""
from collections import Counter
from pathlib import Path
import json
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
PREV = Path('research/work-items/RE-001-node115-staking-epoch-default')
sys.path.insert(0,str(PREV))
from compare import base, resolve, sha
import frames

CHAINS = [(0x1989970,0x1a44d90,0x1802e30), (0x31cf310,0x3056840,0x2f87300),
          (0x4963c70,0x49f6b90,0x47da140)]
LOW = CHAINS[0][2]
SIZES = (9999,6004,622)
CONTROL = (9999,6638,664)


def functions(folder, expected):
    found = {}
    for path in base.objects(folder/'deps','alt_state_decode'):
        if b'EpochState' not in path.read_bytes():
            continue
        obj = base.Obj(path)
        for f in obj.funcs:
            if len(f[1]) not in expected:
                continue
            name = base.demangle([f[0]])[0]
            for i,needle in enumerate(('any_inner::<<alt_state_decode::staking::Staking as ',
                                       'any_inner::<<alt_state_decode::staking::EpochState as ',
                                       '<<alt_state_decode::staking::EpochState as ')):
                if needle in name and (i!=2 or '::visit_seq::<serde_core::de::value::SeqDeserializer' in name):
                    if not (i not in found and len(f[1])==expected[i]):
                        raise AssertionError()
                    found[i]=obj,f
                    break
    return [found[i] for i in range(3)]


def edge(pairs,index,x):
    obj,f=pairs[index]
    other,g=pairs[index+1]
    (sym,)=[s for off,k,s,d in f[2] if off==x and k==4 and d==-4]
    if not (obj is other and (sym['st_shndx'],sym['st_value']) == (g[3],g[4])):
        raise AssertionError()


def linked(folder,pairs):
    path=folder/'alt_state_decode_bin'
    lines=subprocess.check_output(['nm','-S',path],text=True).splitlines()
    pcs=[]
    for _,f in pairs:
        (row,)=[line.split() for line in lines if line.endswith(' '+f[0])]
        if not (row[2] in ('t','T') and int(row[1],16)==len(f[1])):
            raise AssertionError()
        pcs.append(int(row[0],16))
    programs=frames.read(path,dict(zip(pcs,SIZES)))
    return [programs[a] for a in pcs]


def check(t,a,pair,index):
    obj,f=pair
    n=SIZES[index]
    if not (a+n==t.fde[a] and a+1 not in t.fde):
        raise AssertionError()
    body=t.read(a,n)
    masks=base.rows_for(f)
    r=base.byte_progress.compare(f[1],body,masks)
    if not (r['relocation_qualified'] and not r['raw_equal']):
        raise AssertionError()
    counts,bad,text=base.operand_check(t,obj,f,a)
    if not (not bad):
        raise AssertionError()
    if index==1:
        if not ({b'validator_states',b'start_time'} <= set(text) and counts['jump-table']==3):
            raise AssertionError()
    if index==2:
        if not (Counter(k for x,k,s,d in f[2])=={2:4,4:10,9:6}):
            raise AssertionError()
        if not (body[0x119:0x11e].hex()=='be1a40f600'):
            raise AssertionError()
    for x in ((),(0xc8a,0x1001),(0x11a,))[index]:
        if not (struct.unpack_from('<I',body,x)[0]==0xf6401a):
            raise AssertionError()
        damaged=bytearray(body)
        damaged[x]^=1
        if not (not base.byte_progress.compare(f[1],damaged,masks)['relocation_qualified']):
            raise AssertionError()
    refs={}
    for x,k,s,d in f[2]:
        b=resolve(t,a+x)-4-d
        if k==9:
            if not (t.rel[b] in t.fde):
                raise AssertionError()
            refs[x]=['got',hex(b),hex(t.rel[b])]
        elif k==4:
            if not (b in t.fde or (b==0x63f0a50 and s.name=='_Unwind_Resume')):
                raise AssertionError()
            refs[x]=['call',hex(b)]
        else:
            if not (k==2):
                raise AssertionError()
            refs[x]=['pc32',hex(b)]
    if index==2:
        descriptor,table,loc,again=(int(refs[x][1],16) for x in (0x29,0x30,0x205,0x212))
        if not (t.read(descriptor+8,8)==struct.pack('<Q',33)):
            raise AssertionError()
        if not (t.read(t.rel[descriptor],33)==b'struct EpochState with 2 elements'):
            raise AssertionError()
        if not (t.read(table,24)==struct.pack('<QQQ',0,16,8) and t.rel[table+24]==0x5c4f180):
            raise AssertionError()
        if not (loc==again):
            raise AssertionError()
        length,line,col=struct.unpack('<QII',t.read(loc+8,16))
        if not ((line,col)==(1096,17) and t.read(t.rel[loc],length).endswith(b'serde_core/src/de/value.rs')):
            raise AssertionError()
    print(hex(a),n,r['raw_equal_bytes'],r['non_relocation_bytes'],flush=True)
    return dict(end=hex(t.fde[a]),target_sha256=sha(body),references=refs,counts=dict(counts),**r)


def run(t,label,programs):
    folder=Path('work/start4')/label/'target/release'
    pairs=functions(folder,SIZES)
    if not (pairs[0][1][1]==(PREV/'bodies.bin').read_bytes()):
        raise AssertionError()
    for index,x in [(0,0x481),(0,0x15e4),(1,0xc02)]:
        edge(pairs,index,x)
        for chain in CHAINS:
            a,b=chain[index:index+2]
            if not (t.read(a+x-1,1)==b'\xe8' and resolve(t,a+x)==b and resolve(t,a+x+1)!=b):
                raise AssertionError()
    source=linked(folder,pairs)
    rows={}
    for chain in CHAINS:
        for i,a in enumerate(chain):
            if not (source[i]==programs[a]):
                raise AssertionError()
            rows[hex(a)]=check(t,a,pairs[i],i)
    sources=[dict(symbol=base.demangle([f[0]])[0],sha256=sha(f[1]),frame=source[i],
                  fields=[[x,k,d] for x,k,s,d in f[2]]) for i,(_,f) in enumerate(pairs)]
    f=pairs[2][1]
    w=dict(start=LOW,end=t.fde[LOW],offset=0,component='staking',dependency=None,
           symbol='EpochState visit_seq with default Unix epoch start_time',
           target_body_sha256=rows[hex(LOW)]['target_sha256'],body_sha256=sha(f[1]),
           relocations=base.rows_for(f),raw_equal_bytes=rows[hex(LOW)]['raw_equal_bytes'])
    return dict(target_sha256=base.SHA,sources=sources,comparisons=rows,windows=[w],
                windows_total=1,bytes_total=len(f[1]),raw_equal_bytes=w['raw_equal_bytes']),f[1]


if __name__=='__main__':
    target=base.Target()
    control=functions(Path('work/epoch4/a/target/release'),CONTROL)
    programs=frames.read('artifacts/node/115/hl-node',{a:n for chain in CHAINS for a,n in zip(chain,SIZES)})
    doc,body=run(target,'a',programs)
    if not ((doc,body)==run(target,'b',programs)):
        raise AssertionError()
    doc['control']=[dict(size=len(f[1]),sha256=sha(f[1])) for _,f in control]
    for name,data in [('bodies.bin',body),('census.json',(json.dumps(doc,indent=1,sort_keys=True)+'\n').encode())]:
        path=HERE/name
        if '--write' in sys.argv:
            path.write_bytes(data)
        if not (path.read_bytes()==data):
            raise AssertionError()
    base.HERE=HERE
    base.verify()
