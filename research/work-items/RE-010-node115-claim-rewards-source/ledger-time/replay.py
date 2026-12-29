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
        assert (i.mnemonic,i.size)==(t.mnemonic,t.size)
        if 'rip' not in i.op_str:
            continue
        assert i.disp_size==t.disp_size==4 and i.disp_offset==t.disp_offset
        pos=off+i.disp_offset
        mask.update(range(pos,pos+4))
        a,b=rip(i),rip(t)
        print('disp32',hex(pos),hex(a),hex(b))
        if b in data:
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
    assert not bad(raw) and bad(bytes([raw[0]^1])+raw[1:])==[0]
    return raw


if __name__=='__main__':
    trace(0x57a6f10)
    start=0x162a760
    assert rel[rip(ins[0x57a6f5b])]==start
    trace(start)
    print('clock slot',hex(rip(ins[0x57a6f5b])))
    src=(source/'time.rs').read_text(encoding="utf-8")+"""
fn main(){
    for seconds in 0..86400 {
        for nanos in [0,1,1000,1000000,999999999,1000000000,1000010000,1999999999] {
            println!("{}", LedgerTime{seconds,nanos});
        }
    }
}
"""
    with tempfile.TemporaryDirectory() as tmp:
        w=Path(tmp)
        for build in range(2):
            (w/'probe.rs').write_text(src, encoding="utf-8")
            run('rustc','--edition=2024','-C','lto=thin','-O','probe.rs',cwd=w)
            raw=compare(w/'probe','LedgerTime',start,{k:10 for k in (0x46c7a4,0x46c7ae,0x46c7b8)},
                        {0x64e0270:'3impmNtB9_7Display3fmt',0x64df6f0:'core3fmt5write'})
            assert build==0 or raw==previous
            previous=raw
            output=run(w/'probe')
            rows=iter(output.splitlines())
            errors=0
            for s in range(86400):
                prefix=f'{s//3600:02}:{s//60%60:02}:'
                for n in (0,1,1000,1000000,999999999,1000000000,1000010000,1999999999):
                    leap=n>=10**9
                    x=n-leap*10**9
                    def test(m,r,limit):
                        v=(m*x)&0xffffffff
                        return ((v>>r)|(v<<(32-r))&0xffffffff)<=limit
                    if not x: tail=''
                    elif test(0x68c26139,6,0x10c6): tail=f'.{x*0x431bde83>>50:03}'
                    elif test(0x26e978d5,3,0x418937): tail=f'.{x*0x10624dd3>>38:06}'
                    else: tail=f'.{x:09}'
                    line=next(rows)
                    assert line==prefix+f'{s%60+leap:02}'+tail
                    errors+=line!=prefix+f'{s%60:02}'+tail
            assert next(rows,None) is None and errors==259200
            print('passed',86400*8,'without leap differences',errors,digest(output.encode()))
