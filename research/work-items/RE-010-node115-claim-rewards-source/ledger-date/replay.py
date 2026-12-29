"""Run from project root. Only independent Rust runs, never the target."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone

sys.path.insert(0, "tools")
from x86_115 import load_image, SHA256

assert __debug__ and SHA256 == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = load_image()
packet = Path(__file__).parent
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(va, length):
    offset = image.offset(va)
    return bytes(image.blob[offset:offset+length])


def body(start, end, ranges):
    assert image.exact_fde(start) == (start, end)
    data = read(start, end-start)
    print(hex(start), hex(end), len(data), digest(data))
    ins = {}
    for i in cs.disasm(data, start):
        ins[i.address] = i
        if any(a <= i.address < b for a, b in ranges):
            print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    assert i.address + i.size == end
    return ins


def rip(i):
    return i.address + i.size + i.disp


def run(*cmd, **kw):
    return subprocess.check_output(cmd, text=True, **kw)


print(SHA256, sys.version.split()[0], capstone.__version__, run("rustc", "-V").strip())
print(run('objcopy','-V').splitlines()[0])
ins = {}
def trace(start,*ranges):
    end = image.exact_fde(start)[1]
    ins.update(body(start,end,ranges or [(start,end)]))


rel=image.relative()
source=Path('src/node115-claim-rewards')


def compare(binary, name, start, data, helpers):
    symbols=run('nm','-S',binary).splitlines()
    [(base,size)]=[(int(a,16),int(n,16)) for line in symbols if name in line
                   for a,n,_,_ in [line.split()]]
    sections=[line.split() for line in run('readelf','-SW',binary).splitlines()
              if ' PROGBITS ' in line and line.split()[1] in ('.text','.rodata')]
    blob=binary.read_bytes()
    def get(a,n):
        [pos]=[int(s[4],16)+a-int(s[3],16) for s in sections
               if 0<=a-int(s[3],16)<=int(s[5],16)-n]
        return blob[pos:pos+n]
    got={int(s[0],16):int(s[3],16) for line in run('readelf','-rW',binary).splitlines()
         if 'R_X86_64_RELATIVE' in line for s in [line.split()]}
    raw=get(base,size)
    target=read(start,image.exact_fde(start)[1]-start)
    print(name,hex(base),size,digest(raw),raw.hex())
    assert size==len(target)
    mask=set()
    for i in cs.disasm(raw,base):
        off=i.address-base
        t=ins[start+off]
        assert i.size==t.size
        if 'rip' not in i.op_str:
            continue
        assert i.disp_size==t.disp_size==4 and i.disp_offset==t.disp_offset
        pos=off+i.disp_offset
        mask.update(range(pos,pos+4))
        a,b=rip(i),rip(t)
        print('disp32',hex(pos),hex(a),hex(b))
        if b==0x6405468:
            print("panic location metadata excluded",hex(rel[b]))
        elif b in data:
            n=data[b]
            value=get(a,n)
            print('data',n,value.hex())
            assert value==read(b,n)
            assert bytes([value[0]^1])+value[1:]!=read(b,n)
        else:
            assert any(line.startswith(f'{got[a]:016x} ') and line.endswith(helpers[b]) for line in symbols)
            print('relative',hex(got[a]),hex(rel[b]),helpers[b])
    def bad(buf):
        return [k for k in range(size) if buf[k]!=target[k] and k not in mask]
    print('raw matches',sum(x==y for x,y in zip(raw,target)),'masked',len(mask),'residual',bad(raw))
    assert bad(raw)==[39,44] and bad(bytes([raw[0]^1])+raw[1:])==[0,39,44]
    assert raw[39]==220 and raw[44]==0x87 and target[39]==221 and target[44]==0x83
    return raw


trace(0x57a6f10)
start=0x1628bc0
assert rel[rip(ins[0x57a6f23])]==start
trace(start)
print('date slot',hex(rip(ins[0x57a6f23])))
table=read(0x46bfcb,733)
src=(source/'date.rs').read_text(encoding="utf-8")+"""
fn main(){
    std::panic::set_hook(Box::new(|_|{}));
    for y in [-262144i32,-1,0,1,2024,9999,10000,262143] {
        for i in 0..1024 {
            let date=LedgerDate((y<<13)|(i<<3)|(i&7));
            match std::panic::catch_unwind(|| format!("{date}")) {
                Ok(text)=>println!("{text}"),
                Err(_)=>println!("bounds"),
            }
        }
    }
}
"""
with tempfile.TemporaryDirectory() as tmp:
    w=Path(tmp)
    for build in range(2):
        (w/'probe.rs').write_text(src, encoding="utf-8")
        run('rustc','--edition=2024','-C','lto=thin','-O','probe.rs',cwd=w)
        raw=compare(w/'probe','LedgerDate',start,{0x46bfcb:733,0x459860:8},
                    {0x64e02e0:'3implNtB9_7Display3fmt',0x64df6f0:'core3fmt5write',
                     0x64df620:'18panic_bounds_check'})
        assert build==0 or raw==previous
        previous=raw
        output=run(w/'probe')
        rows=iter(output.splitlines())
        errors=0
        for year in (-262144,-1,0,1,2024,9999,10000,262143):
            prefix=f'{year:04}' if 0<=year<10000 else f'{year:+05}'
            for i in range(1024):
                line=next(rows)
                if i>=733:
                    assert line=='bounds'
                    continue
                def model(correction):
                    v=i+correction
                    return f'{prefix}-{v>>6:02}-{(v>>1)&31:02}'
                assert line==model(table[i])
                errors+=line!=model(table[i^1] if i<732 else table[i])
                if i in (120,121,732): print(year,i,line)
        assert next(rows,None) is None and errors
        print('display',733*8,'bounds',291*8,'flip kind errors',errors,digest(output.encode()))
