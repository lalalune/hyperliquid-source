#!/usr/bin/env python3
"""MIT. Static target interpretation vs independent Rust; no captured execution."""
import hashlib,json,pathlib,struct,subprocess,sys,tempfile
sys.dont_write_bytecode=True
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parents[2]
sys.path.insert(0,str(ROOT/'tools'))
import x86_115 as X
MAX=(1<<64)-1
OUT,DEC,DATA=[X.HEAP_BASE+n for n in (0x100,0x2000,0x4000)]

def target(img,case,patches=None):
    limited,count,limit,wire=case
    m=X.Machine(img,patches=patches)
    m.real=frozenset((0x5821340,0x58214b0,0x5822710,0x5822700))
    for slot in (0x64e7f80,0x64e7f78):m.memory.statics[slot]=img.relative()[slot]
    def copy(q):
        dst,src,n=(q.regs[r] for r in (X.RDI,X.RSI,X.RDX))
        q.memory.put_bytes(dst,q.memory.bytes_at(src,n));q.regs[X.RAX]=dst
    m.memory.statics[0x64df508]=0xf0000000;m.slots[0xf0000000]=copy
    m.memory.put_bytes(DEC,struct.pack('<QQQQQ',limited,limit,DATA,len(wire),count))
    m.memory.put_bytes(DATA,wire)
    m.run(0x5968840,{X.RDI:OUT,X.RSI:DEC})
    prefix=f'{m.memory.read(DEC+16,8)-DATA} {m.memory.read(DEC+32,8)} '
    if m.memory.read(OUT,8)==0:
        result=f'ok {m.memory.read(OUT+0x808,8)} {m.memory.read(OUT+0x810,8)} '+m.memory.bytes_at(OUT+8,2048).hex()
    else:
        assert m.memory.read(OUT,8)==1
        tag=m.memory.read(OUT+8,1)
        if tag==0:result=f'short {m.memory.read(OUT+16,8)}'
        elif tag==2:result='limit'
        elif tag==3:result=f'type {m.memory.read(OUT+9,1)} {m.memory.read(OUT+10,1)}'
        else:raise AssertionError(tag)
    return prefix+result,m.seen

def enc(n):
    if n<=250:return bytes([n])
    width,marker=(2,251) if n<=65535 else ((4,252) if n<=0xffffffff else (8,253))
    return bytes([marker])+n.to_bytes(width,'little')

def cases():
    block=bytes((i*37+11)%256 for i in range(2048))
    result=[]
    # Every truncation of the largest canonical word pair, plus trailing bytes.
    wire=enc(MAX)+enc(1<<32)+block
    for n in range(len(wire)+1):result.append((1,0,2064,wire[:n]))
    bounds=[0,1,250,251,65535,65536,0xffffffff,1<<32,MAX]
    for a in bounds:
        for b in bounds:
            w=enc(a)+enc(b)+block
            for suffix in (b'',b'\xfe\xff'):
                result.append((1,0,2064,w+suffix))
    # Counter overflow and exact budget boundary at each individual claim.
    for count in (0,1,MAX-2065,MAX-2064,MAX-2063,MAX-17,MAX-16,MAX-15,MAX-8,MAX-7,MAX):
        for limit in sorted({0,7,8,15,16,2063,2064,MAX}):
            for limited in (0,1): result.append((limited,count,limit,b'\x00\x01'+block))
    # Both word positions, fast/slow markers, noncanonical integer tails.
    for prefix in (b'',b'\x07'):
        for marker in range(251,256):
            for tail in range(10):result.append((1,0,MAX,prefix+bytes([marker])+bytes(tail)))
    for marker,width in ((251,2),(252,4),(253,8)):
        for n in (0,1,250):result.append((1,0,2064,bytes([marker])+n.to_bytes(width,'little')+b'\x02'+block))
    return result

def main():
    for name,digest in json.loads((P/'inputs.json').read_text(encoding="utf-8")).items():
        assert hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==digest,name
    blob=(ROOT/'artifacts/node/115/hl-node').read_bytes()
    assert hashlib.sha256(blob).hexdigest()==X.SHA256
    img=X.Image(blob)
    assert img.relative()[0x64e7f80]==0x5822710 and img.relative()[0x64e7f78]==0x5822700
    memcpy=[r for r in img.relocations() if r[0]==0x64df508]
    assert len(memcpy)==1 and memcpy[0][1:]==(6,0,7),memcpy
    inputs=cases()
    stdin=''.join(f'{a} {b} {c} {w.hex() or "-"}\n' for a,b,c,w in inputs)
    with tempfile.TemporaryDirectory(prefix='.build-',dir=P) as temp:
        exe=pathlib.Path(temp)/'model';outputs=[]
        for opt in ('0','3'):
            subprocess.run(['rustc','+1.95.0','--edition=2021','-C',f'opt-level={opt}','-C','overflow-checks=yes',str(P/'model.rs'),'-o',str(exe)],check=True)
            outputs.append(subprocess.check_output([str(exe)],input=stdin,text=True).splitlines())
        assert outputs[0]==outputs[1]
    rows=[];seen=set()
    for case,expected in zip(inputs,outputs[0],strict=True):
        actual,visited=target(img,case);seen |= visited
        assert actual==expected,(case[:3],len(case[3]),actual[:120],expected[:120])
        rows.append({'limited':case[0],'initial':case[1],'limit':case[2],'wire_len':len(case[3]),'wire_sha256':hashlib.sha256(case[3]).hexdigest(),'result':actual if ' ok ' not in actual else actual.split(' ok ')[0]+' ok '+hashlib.sha256(bytes.fromhex(actual.split()[-1])).hexdigest()+' '+' '.join(actual.split()[3:5])})
    full=(1,0,2064,b'\x01\x02'+bytes((i*37+11)%256 for i in range(2048)))
    controls=[]
    mutations=[('bulk-charge',0x58214cc,1,full),('bulk-short-threshold',0x58214e9,0xfe,(1,0,2064,full[3][:-1])),
        ('bulk-overflow-equality',0x58214c3,0x73,(1,MAX-2064,MAX,full[3])),
        ('scalar-charge',0x5821357,7,full),('scalar-overflow-equality',0x582134e,0x73,(1,MAX-8,MAX,full[3])),
        ('copy-size',0x5821525,7,full),('first-field-offset',0x5968969,9,full),
        ('slow-marker-consumption',0x5822720,0,(1,0,2064,b'\xff'))]
    for name,addr,byte,case in mutations:
        baseline,_=target(img,case)
        mutant,_=target(img,case,{addr:byte})
        assert baseline!=mutant,name
        controls.append({'name':name,'address':hex(addr),'before':blob[img.offset(addr)],'after':byte,'baseline':baseline[:100],'mutant':mutant[:100]})
    fdes=[]
    for a,b in sorted({img.fde(pc) for pc in seen}):
        fdes.append({'start':hex(a),'end':hex(b),'sha256':hashlib.sha256(blob[img.offset(a):img.offset(a)+b-a]).hexdigest()})
    # Pin precise greeting-to-record call edges, not the changing global inventory.
    edges=[]
    for site,dest in ((0x5821dd9,0x582b520),(0x582b576,0x4e05c10),(0x4e05c56,0x5968840)):
        raw=blob[img.offset(site):img.offset(site)+5]
        assert raw[0]==0xe8 and site+5+struct.unpack('<i',raw[1:])[0]==dest,(hex(site),raw.hex())
        edges.append({'site':hex(site),'target':hex(dest),'bytes':raw.hex()})
    result={'target':X.SHA256,'fdes':fdes,'edges':edges,'relocations':[list(r) for r in img.relocations() if r[0] in (0x64e7f80,0x64e7f78,0x64df508)],'tables':{hex(a):blob[img.offset(a):img.offset(a)+16].hex() for a in (0x935bec,0x935c34)},'cases':rows,'controls':controls}
    rendered=json.dumps(result,sort_keys=True,separators=(',',':'))+'\n'
    if '--record' in sys.argv:(P/'results.json').write_text(rendered, encoding="utf-8")
    else:assert (P/'results.json').read_text(encoding="utf-8")==rendered,'evidence drift'
    print(json.dumps({'status':'PASS','differential_cases':len(rows),'corruption_controls':len(controls),'profiles':['opt0','opt3']}))
if __name__=='__main__':main()
