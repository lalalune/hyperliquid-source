#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Read authenticated ELF as data; execute only independently authored Rust."""
import hashlib, json, pathlib, struct, subprocess, sys, tempfile
sys.dont_write_bytecode = True
HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X
MAX = (1 << 64)-1
OUT, VALUE, ENC, DATA = [X.HEAP_BASE+n for n in (0x100, 0x1000, 0x3000, 0x5000)]
class Boundary(Exception): pass

def require(ok, msg):
    if not ok: raise AssertionError(msg)

def blob(words, prefix):
    return b''.join(bytes((i*71+j*17+prefix)%256 for j in range(2048))+struct.pack('<QQ',*words[2*i:2*i+2]) for i in range(3))

def target(im, words, initial=0, prefix=0, sizing=False, capacity=None, patches=None):
    m = X.Machine(im, patches=patches)
    m.real = frozenset((0x5822910,0x5822b90))
    m.memory.put_bytes(VALUE, blob(words,prefix))
    m.memory.put_bytes(OUT, bytes([0xcc])*32)
    cap = 6300 if capacity is None else capacity
    m.memory.put_bytes(DATA, bytes([0xa7])*prefix+bytes([0xcc])*6400)
    m.memory.put_bytes(ENC, struct.pack('<QQQQQ',0,0,initial if sizing else cap,DATA,prefix))
    status = 'ok'; stops = []
    def panic(q):
        require(q.regs[X.RDI] == 0x64b0ef0,'panic location')
        stops.append('overflow'); raise Boundary()
    def reserve(q):
        stops.append('reserve'); raise Boundary()
    def copy(q):
        require(q.regs[X.RDX] == 2048,'fixed copy size')
        q.memory.put_bytes(q.regs[X.RDI],q.memory.bytes_at(q.regs[X.RSI],2048))
        q.regs[X.RAX] = q.regs[X.RDI]
    m.memory.statics[0x64df520] = 0xf0000010
    m.slots[0xf0000010] = panic
    m.memory.statics[0x64df508] = 0xf0000020
    m.slots[0xf0000020] = copy
    m.calls[0x5963a10] = reserve
    try: m.run(0x5b3e300 if sizing else 0x5b3e0b0, {X.RDI:OUT,X.RSI:VALUE,X.RDX:ENC})
    except Boundary: status = stops[-1]
    if status == 'ok': require(m.memory.read(OUT,8)==8,'success tag')
    count = m.memory.read(ENC+(16 if sizing else 32),8)
    if not sizing:
        require(m.memory.bytes_at(DATA+count,8)==bytes([0xcc])*8, 'tail canary')
        return status,count,m.memory.bytes_at(DATA,count)
    return status,count

def widths(words):
    return [1 if n<251 else 3 if n<65536 else 5 if n<1<<32 else 9 for n in words]

def cases():
    edges = [0,1,249,250,251,252,65534,65535,65536,65537,(1<<32)-1,1<<32,MAX]
    result = [(0,i%4,[edges[(i+j*3)%len(edges)] for j in range(6)]) for i in range(39)]
    # Boundary at each individual scalar marker, scalar payload and fixed block.
    for words in ([0]*6,[251,65536,1<<32,MAX,250,65535],[MAX]*6):
        running=0; boundaries={0,MAX}
        for i,w in enumerate(widths(words)):
            for add in ([1] if w==1 else [1,w-1]):
                running+=add
                for delta in (-1,0,1):
                    v=MAX-running+delta
                    if 0<=v<=MAX: boundaries.add(v)
            if i%2:
                running+=2048
                for delta in (-1,0,1): boundaries.add(MAX-running+delta)
        result.extend((c,0,list(words)) for c in sorted(boundaries))
    return result

def static(im):
    import capstone
    cs=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    functions=[]
    for va in (0x5b3e0b0,0x5b3e300,0x5822910,0x5822b90):
        lo,hi=im.exact_fde(va); raw=im.blob[im.offset(lo):im.offset(lo)+hi-lo]
        functions.append(dict(start=hex(lo),end=hex(hi),sha256=hashlib.sha256(raw).hexdigest(),
            instructions=[f'{i.address:x}: {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in cs.disasm(raw,lo)]))
    # Bind the actual caller to both selected child entries, not a schema label.
    calls=[]
    for va,expected in ((0x5820410,0x5b3e0b0),(0x58200f0,0x5b3e300)):
        lo,hi=im.exact_fde(va); raw=im.blob[im.offset(lo):im.offset(lo)+hi-lo]
        for i in cs.disasm(raw,lo):
            if i.mnemonic=='call' and i.op_str==hex(expected):
                calls.append(dict(va=hex(i.address),hex=i.bytes.hex(),target=hex(expected)))
    require(len(calls)==2,'caller ownership')
    imports=[]
    for slot,kind,addend,symbol in im.relocations():
        if slot==0x64df508:
            sym=im.named['.dynsym']['offset']+symbol*24
            name_at=struct.unpack_from('<I',im.blob,sym)[0]+im.named['.dynstr']['offset']
            name=im.blob[name_at:im.blob.index(b'\0',name_at)].decode()
            require(name=='memcpy','copy import binding')
            imports.append(dict(slot=hex(slot),kind=kind,symbol=name))
    require(len(imports)==1,'copy import missing')
    return dict(target_sha256=X.SHA256,functions=functions,caller_edges=calls,imports=imports,
        sources={p:hashlib.sha256((ROOT/p).read_bytes()).hexdigest() for p in
                 ('tools/x86_115.py','tools/elf_index.py','tools/fde_extents.py')})

def main():
    im=X.load_image(); records=static(im); vectors=cases()
    with tempfile.TemporaryDirectory(prefix='.rust-',dir=HERE) as td:
        exe=pathlib.Path(td)/'model'
        subprocess.run(['rustc','--edition=2021','-C','opt-level=2',str(HERE/'model.rs'),'-o',str(exe)],check=True)
        inp=''.join(' '.join(map(str,[c,p,*w]))+'\n' for c,p,w in vectors)
        lines=subprocess.run([str(exe)],input=inp,text=True,capture_output=True,check=True).stdout.splitlines()
    require(len(lines)==len(vectors),'Rust row count')
    rows=[]
    for (c,p,w),line in zip(vectors,lines):
        status,count,encoded=line.split(); wire=bytes.fromhex(encoded)
        actual=target(im,w,c,p,sizing=True)
        require(actual==(status,int(count)),f'size mismatch {c} {w}: {actual}')
        # Cross-pass exact bytes, prefix and canary; sufficient exact capacity.
        written=target(im,w,prefix=p,capacity=len(wire))
        require(written==('ok',len(wire),wire),'wire mismatch')
        rows.append(dict(initial=c,prefix=p,words=w,status=status,count=int(count),
                         length=len(wire),wire_sha256=hashlib.sha256(wire).hexdigest()))
    controls=[]
    # Each block's insufficient-capacity edge stops at reserve, preserving prior bytes.
    w=[0]*6
    for part in range(3):
        length=part*2050+2
        for spare in (0,2047):
            result=target(im,w,capacity=length+spare)
            require(result[0:2]==('reserve',length),'reserve boundary')
            controls.append(dict(part=part,capacity=length+spare,length=result[1],stop=result[0]))
    # Corrupt all three copy source offsets / count increments plus primitive threshold.
    mutations=[(0x5b3e12f+1,0x01),(0x5b3e18e+3,0x11),(0x5b3e207+3,0x21),
               (0x5b3e36b+2,0x09),(0x5b3e3c5+2,0x09),(0x5b3e417+2,0x09),
               (0x5822915+3,0xfc),(0x5822b91+3,0xfc)]
    w=[251]*6
    corrupt=[]
    for va,value in mutations:
        sizing=va in (0x5b3e36d,0x5b3e3c7,0x5b3e419,0x5822b94)
        baseline=target(im,w,sizing=sizing)
        try: detected=target(im,w,sizing=sizing,patches={va:value})!=baseline
        except AssertionError: detected=True
        require(detected,f'undetected mutation {va:x}')
        corrupt.append(dict(va=hex(va),original=im.blob[im.offset(va)],replacement=value,detected=True))
    result=dict(records=records,rows=rows,capacity_controls=controls,corruptions=corrupt)
    dest=HERE/'measurements.json'
    if '--record' in sys.argv: dest.write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
    else: require(json.loads(dest.read_text(encoding="utf-8"))==result,'record drift')
    print(f'PASS {len(rows)} Rust/target sizing and exact-wire pairs; {len(controls)} capacity stops; {len(corrupt)} corruptions')
if __name__=='__main__': main()
