"""MIT: static #115 joins and independent Rust/Python dvs subtree comparison."""
import hashlib, importlib.util, json, struct, subprocess, sys
from pathlib import Path
import capstone
ROOT=Path(__file__).resolve().parents[3]; P=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'tools'))
from freeze_snapshot_115 import read_va,relative_relocations,rip_target
from elf_index import unwind_index
from fde_extents import eh_frame_records
DIGEST='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
def native():
    data=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert hashlib.sha256(data).hexdigest()==DIGEST
    s,h=unwind_index(data); _,f=eh_frame_records(data,s)
    ix={(x['start'],x['fde']) for x in h}; f=[x for x in f if (x['start'],x['fde']) in ix]
    ranges=[(0x44e70fb,0x44e7116),(0x5afbbd2,0x5afbc02),
        (0x3c589e0,0x3c58ce5),(0x52afc74,0x52afd0c),
        (0x41f8050,0x41f8056),(0x3d5e950,0x3d5e956),
        (0x141a264,0x141a281),(0x141a2bf,0x141a2ee),(0x141a3b0,0x141a3ff)]
    for start in [0x4da96b0,0x44e9bc0,0x44e9b60,0x4513370,0x41adc70,0x141b1e0,0x141b9b0,0x14199b0,
                  0x41ae280,0x3c4d910,0x4512b40]:
        e=next(x for x in f if x['start']==start); ranges.append((start,e['end']))
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    windows=[]; out=[]
    for a,b in ranges:
        raw=read_va(data,a,b-a); ins=list(md.disasm(raw,a)); assert sum(x.size for x in ins)==len(raw)
        e=next(x for x in f if x['start']<=a<b<=x['end'])
        windows.append(dict(va=hex(a),end=hex(b),fde=[hex(e['start']),hex(e['end'])],bytes=raw.hex()))
        out += [f'{x.address:x}: {x.bytes.hex()} {x.mnemonic} {x.op_str}'.rstrip() for x in ins]
    rel=relative_relocations(data)
    expected={0x648ca10:0x3c589e0,0x648ca18:0x3c4d910,
        0x6476f20:0x41f8050,0x6477498:0x44e9bc0,0x64774a0:0x44e9b60,
        0x648ca38:0x4513370,0x648ca40:0x4512b40,
        0x648cb50:0x14199b0,0x6474010:0x14199b0,
        0x648e7c8:0x3d5e950,0x64df5a0:0x141b1e0,0x64df600:0x141b9b0,
        0x648e5d8:0x459280,0x648e5e8:0x459348,
        0x648e5e0:0x648e1f0,0x648e5f0:0x648e1f0,0x648e208:0x14199b0}
    for a,b in expected.items():assert rel[a]==b
    assert read_va(data,0x459280,8)==struct.pack('<Q',1)
    assert read_va(data,0x459348,8)==bytes(8)
    assert read_va(data,0x93e530,3)==b'dvs'
    for a,op,n,dst in [(0x44e7107,'488d05',7,0x648c9f8),
        (0x5afbbd2,'488d35',7,0x93e530),(0x3c58b82,'4c8d35',7,0x6476f08),
        (0x3c58b89,'4c8d3d',7,0x6477480),(0x44e9bd0,'488d0d',7,0x648ca20),
        (0x44e9be1,'488d0d',7,0x648cb38),
        (0x3c58ce0,'e8',5,0x41adc70),(0x44e9c3c,'e8',5,0x41adc70),
        (0x5afbbfd,'e8',5,0x4da96b0),(0x4da977d,'e8',5,0x52afae0)]:
        assert rip_target(data,a,bytes.fromhex(op),n)==dst
    record=dict(target_sha256=DIGEST,windows=windows,relocations={hex(a):hex(b) for a,b in expected.items()})
    text='\n'.join(out)+'\n'
    if '--capture' in sys.argv:
        (P/'native.json').write_text(json.dumps(record,indent=2)+'\n', encoding="utf-8");(P/'observations.txt').write_text(text, encoding="utf-8")
    else:
        assert record==json.loads((P/'native.json').read_text(encoding="utf-8"));assert text==(P/'observations.txt').read_text(encoding="utf-8")
    controls=0
    for w in windows:
        raw=bytes.fromhex(w['bytes'])
        for k in [0,len(raw)//2,len(raw)-1]:
            bad=bytearray(raw);bad[k]^=1;assert read_va(data,int(w['va'],16),len(raw))!=bad;controls+=1
    print(f'PASS {len(windows)} FDE-contained windows / {sum(len(bytes.fromhex(w["bytes"])) for w in windows)} bytes; {len(expected)} descriptor/constant relocations; {controls} byte controls')

def load_ref():
    path=ROOT/'research/work-items/RE-009-node115-hash-signature-tracker-root/reference.py'
    spec=importlib.util.spec_from_file_location('reference',path);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);m.self_test();return m

def oracle(ref,rows,head,n):
    streams=[bytearray() for _ in range(5)]; any_time=False
    for j in range(n):
        row=rows[(head+j)%len(rows)];streams[0]+=row[:20]
        date,sec,frac=struct.unpack('<iII',row[40:52]);present=date!=0
        if present:
            any_time=True;y=(date>>13)-1;ordinal=(date>>4)&511
            days=365*y+y//4-y//100+y//400+ordinal-719163
            streams[1]+=struct.pack('<qI',days*86400+sec,frac)
        streams[2]+=struct.pack('<Q',int(present));streams[3]+=row[24:32];streams[4]+=row[32:40]
    count=bytearray(struct.pack('<Q',n))
    raw=[streams[0],[[streams[1] if any_time else None,streams[2]],streams[3],streams[4]],count] if n else [None,None,count]
    enc=ref.encode(ref.reduce(raw));return enc.hex()+' '+ref.blake3(enc).hex()

def row(i,present=True,year=2000,ordinal=60,sec=86399,frac=999999999):
    b=bytearray((i*31+j*7)%256 for j in range(56))
    b[40:52]=struct.pack('<iII',(year<<13)|(ordinal<<4)|(i%16) if present else 0,sec,frac)
    return bytes(b)

def check():
    ref=load_ref(); cases=[]
    for cap in range(9):
        rows=[row(i,i%3!=0) for i in range(cap)]
        for head in range(max(1,2*cap)):
            for n in range(cap+1):cases.append((rows,head,n))
    for n in [1,2,63,64,65,85,86,127,128,129]:
        for present in [False,True]:cases.append(([row(i,present) for i in range(n)],n-1,n))
    for year in [-262144,-400,-1,0,1,1900,2000,262143]:
        for ordinal in [1,59,60,365,366]:
            cases.append(([row(0,True,year,ordinal,86399,1999999999)],0,1))
    rows=[row(0,False),row(1),row(2,False),row(3,True,1970,1,0,0)]
    poison=[]
    for r in rows:
        b=bytearray(r)
        for k in [20,21,22,23,52,53,54,55]:b[k]^=255
        if b[40:44]==bytes(4):
            for k in range(44,52):b[k]^=255
        poison.append(bytes(b))
    assert oracle(ref,rows,3,4)==oracle(ref,poison,3,4)
    cases += [(rows,3,4),(poison,3,4)]
    for off in [0,24,32,40,44,48]:
        changed=list(rows);b=bytearray(changed[3]);b[off]^=16 if off==40 else 1;changed[3]=bytes(b)
        assert oracle(ref,changed,3,4)!=oracle(ref,rows,3,4);cases.append((changed,3,4))
    assert oracle(ref,rows,0,4)!=oracle(ref,rows,3,4)
    assert oracle(ref,sorted(rows),0,4)!=oracle(ref,rows,3,4)
    # Empty source never reads head; absent Time never reads sec/frac/padding.
    cases.append(([],999,0))
    expected=[oracle(ref,*c) for c in cases]
    invalid=[([],0,1),([row(0)],2,1),([row(0)],0,2)]
    inp=''.join(f'{h} {n} '+b''.join(r).hex()+'\n' for r,h,n in cases+invalid)
    work=ROOT/'work/worker48-round7/dvs';work.mkdir(parents=True,exist_ok=True)
    subprocess.run(['cargo','build','--offline','--locked','-j','2','--manifest-path','src/node115-abci/Cargo.toml','--target-dir',str(work/'target')],cwd=ROOT,check=True)
    for opt in [0,2]:
        out=work/f'project-{opt}'
        subprocess.run(['rustc','--edition=2024','-C',f'opt-level={opt}',str(P/'project.rs'),'--extern',f'node115_abci={work}/target/debug/libnode115_abci.rlib','-L',f'dependency={work}/target/debug/deps','-o',str(out)],check=True)
        actual=subprocess.run([str(out)],input=inp,text=True,capture_output=True,check=True).stdout.splitlines()
        assert actual==expected+['invalid']*len(invalid),next((i for i,(a,b) in enumerate(zip(actual,expected)) if a!=b),len(actual))
    wrong=ref.encode(ref.reduce([bytearray(),[[bytearray(),bytearray()],bytearray(),bytearray()],bytearray(8)]))
    assert expected[0].split()[0]!=wrong.hex()
    print(f'PASS {len(cases)} complete subtree Rust/Python comparisons at both opt levels; {len(invalid)} harness-domain rejections')
    print('PASS empty/all-absent/mixed/present; single-subtraction head; padding/absent-payload poison; field/order/sort/omitted-child controls; calendar and hash-block boundaries')
    print('synthetic empty:',expected[0]);print('synthetic mixed digest:',oracle(ref,rows,3,4).split()[1])
if __name__=='__main__':
    for p,h in json.loads((P/'source-hashes.json').read_text(encoding="utf-8")).items():assert hashlib.sha256((ROOT/p).read_bytes()).hexdigest()==h,p
    native()
    if '--capture' not in sys.argv:check()
