"""Test GNU property intersection and the resolver on real C++ imports."""
from pathlib import Path
from hashlib import sha256
import runpy
import struct
import tempfile

base = Path(__file__).resolve().parent.parent/'gcc13-thread-pie'
b = runpy.run_path(str(base/'replay.py'))
run, target, relative = (b[k] for k in ('run','target','relative'))


def inspect(file, count, split):
    sections = {}
    for line in run('readelf','-WS',file).splitlines():
        if ']' in line:
            x = line.split(']')[1].split()
            if x and x[0] in ('.plt','.got.plt','.dynamic','.plt.sec','.got'):
                sections[x[0]] = tuple(int(f,16) for f in x[2:5])
    data = b['node'] if file==target else file.read_bytes()
    plt,off,size = sections['.plt']
    key = '.got.plt' if '.got.plt' in sections else '.got'
    print('slots section',key)
    got,gpos,gsize = sections[key]
    assert gsize==24+8*count
    header = data[gpos:gpos+24]
    assert struct.unpack('<QQQ',header)==(sections['.dynamic'][0],0,0)
    resolver = data[off:off+16]
    assert resolver[:2]==b'\xff\x35' and resolver[6:8]==b'\xff\x25'
    assert relative(resolver,2,plt)==got+8 and relative(resolver,8,plt)==got+16
    print('resolver',hex(plt),resolver.hex(),hex(got),header.hex())
    slots = b['edges'](file)[1]
    assert len(slots)==count
    assert size==16*(1+count*(2 if split and '.plt.sec' not in sections else 1))
    if '.plt.sec' in sections:
        assert split and sections['.plt.sec'][2]==16*count
    rows = {}
    for i,(cell,symbol) in enumerate(slots.items()):
        pc = plt+16*(i+1)
        p = off+16*(i+1)
        stub = data[p:p+16]
        assert cell==got+24+8*i
        init = struct.unpack_from('<Q',data,gpos+cell-got)[0]
        if split:
            va,start,_ = sections.get('.plt.sec',(plt+16*(count+1),off+16*(count+1),0))
            branch = data[start+i*16:start+i*16+16]
            assert branch.startswith(b['ibt']+b'\xff\x25')
            assert relative(branch,6,va+i*16)==cell
            assert stub.startswith(b['ibt']+b'\x68') and init==pc
            k=5
        else:
            branch = stub
            assert stub[:2]==b'\xff\x25' and stub[6]==104 and init==pc+6
            assert relative(stub,2,pc)==cell
            k=7
        assert struct.unpack_from('<I',stub,k)[0]==i
        assert stub[k+4]==233 and relative(stub,k+5,pc)==plt
        assert symbol not in rows
        rows[symbol]=(pc,cell,i,stub,init)
        print(symbol,hex(pc),hex(cell),i,stub.hex(),branch.hex(),hex(init))
    return resolver,rows


def place(raw,pc,cell,i,plt):
    out = bytearray(raw)
    struct.pack_into('<i',out,2,cell-pc-6)
    struct.pack_into('<I',out,7,i)
    struct.pack_into('<i',out,12,plt-pc-16)
    return out


resolver,rows = inspect(target,278,False)
with tempfile.TemporaryDirectory(dir='work') as tmp:
    obj,extra,file = [Path(tmp)/n for n in ('states.o','other.o','pie')]
    b['compile_object'](obj)
    print(run('ld.bfd','--version').splitlines()[0])
    for mode in ('full','branch','return','none'):
        opt = '-fcf-protection='+mode
        run('g++',opt,'-x','c++','-c','/dev/null','-o',extra)
        print(opt,sha256(extra.read_bytes()).hexdigest(),run('readelf','-n',extra) or 'no notes')
        for name,cmd in dict(b['providers'],bfd=['ld.bfd']).items():
            icf = [] if name=='bfd' else ['--icf=none']
            run(*cmd,*b['options'],*icf,obj,extra,*b['libs'],'-o',file)
            print(name,sha256(file.read_bytes()).hexdigest(),run('readelf','-n',file) or 'no notes')
            split = mode in ('full','branch')
            head,linked = inspect(file,6,split)
            assert set(linked)<=set(rows) and set(b['imports'])<=set(linked)
            canonical = bytearray(head)
            for p,delta in [(2,8),(8,16)]:
                struct.pack_into('<i',canonical,p,0x64ee158+delta-0x63f0a30-p-4)
            assert (canonical==resolver)==(name!='gold')
            if split:
                assert all(x[3][:4]!=rows[s][3][:4] for s,x in linked.items())
                continue
            for sym,(_,_,_,stub,_) in linked.items():
                pc,cell,i,raw,_ = rows[sym]
                assert raw!=stub and place(stub,pc,cell,i,0x63f0a30)==raw
                for field in (pc,cell,i,0x63f0a30):
                    args = [v^1 if v==field else v for v in (pc,cell,i,0x63f0a30)]
                    assert place(stub,*args)!=raw
            print('matched imports',len(linked),'resolver padding',head[12:]==resolver[12:])
