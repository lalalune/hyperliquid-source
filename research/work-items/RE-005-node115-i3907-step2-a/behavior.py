"""Static interpretation with the four opaque projections used by app.rs."""
import struct
import subprocess
import sys
from build import ROOT, sha

sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as x

MAX = 2**64 - 1
CASES = ([(0,n,0) for n in [MAX,0,1,250,251,65535,65536]] +
         [(0,n,MAX-2) for n in [MAX,0,1]] +
         [(1,n,0) for n in [MAX,0,1,2,250,251]] +
         [(1,2,n) for n in [1,250,251,65535,65536]])


def number(n):
    if n < 251:
        return bytes([n])
    width = 2 if n < 65536 else 4 if n < 2**32 else 8
    return bytes([{2:251,4:252,8:253}[width]]) + n.to_bytes(width,'little')


def interpret(image, mode, n, initial):
    machine = x.Machine(image)
    machine.real = {0x58292c0,0x5b57470,0x5b571f0,0x5822b90,0x5822910}
    mem = machine.memory
    mem.reset()
    base = x.HEAP_BASE
    result, arg, counter = base, base+128, base+256
    first, second, array = base+1024, base+2048, base+4096
    ptrs, empty, shared, body = [base+off for off in (120000,121000,122000,123000)]
    buf = base+300000
    trace, requests = [], []

    def words(where,*values):
        mem.put_bytes(where,struct.pack('<'+'Q'*len(values),*values))

    def header(where,marker,count):
        words(where,count,8,count)
        words(where+304,*([11]*4+[22]*4))
        mem.write(where+368,1,marker)

    def child(label, writing):
        def project(m):
            out, data, enc = [m.regs[k] for k in (x.RDI,x.RSI,x.RDX)]
            if label == 'view':
                assert mem.bytes_at(data,64) == struct.pack('<8Q',*([11]*4+[22]*4))
                v = mem.read(mem.read(data+64,8),1)
            else:
                v = mem.read(data + (0 if label == 'extra' else 16),8)
            b = number(v)
            trace.append(('write' if writing else 'size',label,v))
            if writing:
                assert mem.read(enc+24,8) == buf
                length = mem.read(enc+32,8)
                assert length+len(b) <= requests[0]
                mem.put_bytes(buf+length,b)
                words(enc+32,length+len(b))
            else:
                total = mem.read(enc+16,8)+len(b)
                assert total <= MAX
                words(enc+16,total)
            words(out,8)
            m.regs[x.RAX] = out
        return project

    def allocate(m):
        size = m.regs[x.RDI]
        assert not requests and 0 < size < 200000
        requests.append(size)
        m.regs[x.RAX] = buf

    def copy(m):
        dst, src, size = [m.regs[k] for k in (x.RDI,x.RSI,x.RDX)]
        assert requests and buf <= dst < dst+size <= buf+requests[0]
        mem.copy(dst,src,size)
        m.regs[x.RAX] = dst

    def overflow(m):
        assert m.regs[x.RDI] == 0x64b0ef0 and not mode
        raise x.Panicked()

    machine.calls = {0x5967f70:child('view',False),0x5967290:child('payload',False),
                     0x59681d0:child('view',True),0x5967060:child('payload',True),
                     0x59668d0:child('extra',False),0x5b56f70:child('entries',False)}
    mem.statics.update({0x64df480:0x6355830,0x64df508:1,0x64df520:0x1681da0})
    machine.slots = {0x6355830:allocate,1:copy,0x1681da0:overflow}
    if mode == 0:
        words(arg,first,second)
        words(counter,0,0,initial)
        header(first+16,1,0)
        if n == MAX:
            words(first+392,1<<63)
        else:
            header(first+392,251,n)
            words(first+768,65536)
        words(second+16,0,8,0)
        try:
            addr = machine.run(0x4fb64c0,{x.RDI:result,x.RSI:arg,x.RDX:counter})
            assert addr == result and mem.read(result,8) == 8
            assert (0x4fb655c in machine.seen) == (n != MAX)
            status = 'ok'
        except x.Panicked:
            assert initial == MAX-2 and 0x4fb655c not in machine.seen
            status = 'overflow'
        expected = f'{status} {mem.read(counter+16,8)}'
    else:
        if n == MAX:
            words(arg,1<<63)
        else:
            words(arg,n,array,n)
            for i in range(n):
                row = array+400*i
                header(row,250+i%2,i)
                k = 3 if i == 0 else 0
                words(row+376,k,ptrs,k)
            words(ptrs,empty,shared,shared)
            words(empty,3,1,0,1,0)
            words(shared,3,1,initial,body,initial)
            mem.put_bytes(body,bytes(i%256 for i in range(initial)))
        addr = machine.run(0x5823bc0,{x.RDI:result,x.RSI:arg,x.RDX:0,x.RCX:0})
        assert addr == result and mem.read(result,8) == 8
        size = mem.read(result+24,8)
        assert requests == [size] and mem.read(result+8,8) == size and mem.read(result+16,8) == buf
        assert mem.bytes_at(buf+size,16) == bytes([x.STACK_MARK])*16
        assert (0x5b57470 in machine.seen) == (0x5b571f0 in machine.seen) == (n != MAX)
        assert (0x58292c0 in machine.seen) == (n not in (MAX,0))
        expected = f'{size} {mem.bytes_at(buf,size).hex()}'
    return expected,dict(case=[mode,n,initial],steps=machine.steps,events=len(trace),
                         trace_head=trace[:8],trace_end=trace[-2:],output_head=expected[:72],
                         output_sha256=sha(expected.encode()),requests=requests)


def check_cases(image,d):
    data = ''.join('%d %d %d\n'%case for case in CASES)
    expected, records = zip(*(interpret(image,*case) for case in CASES))
    differences = {}
    for label in ['probe','empty','skip']:
        lines = subprocess.check_output([d/label],input=data,text=True,cwd=d).splitlines()
        bad = [i for i,(a,b) in enumerate(zip(expected,lines,strict=True)) if a != b]
        if label == 'probe':
            assert not bad, bad
        else:
            assert bad
        differences[label] = bad
    return dict(comparisons=records, differences=differences)
