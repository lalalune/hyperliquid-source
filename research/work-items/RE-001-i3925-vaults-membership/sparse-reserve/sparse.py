"""Static analysis of the sparse reserve path. No target execution."""
import random, struct, subprocess, hashlib
import risk_position_update115 as cpu

if not (__debug__):
    raise AssertionError()
image = cpu.load_image(expected='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
ledger, rows, table = [cpu.HEAP_BASE+x for x in (0,4096,28000)]

def lanes(vm):
    # Packet-local semantics for the three signed byte compares missing
    # from the shared decoder. Each follows a zeroing pxor.
    sites = {0x3edb724:('660f640c3e',1,0),0x3edb736:('660f644c3e10',1,16),
             0x3edb759:('660f64043e',0,0)}
    step = vm.step
    for va,(raw,_,_) in sites.items():
        if not (vm.read_code(va,len(raw)//2)==bytes.fromhex(raw)):
            raise AssertionError()
        vm.cache[va]=va
    def run(row):
        if not isinstance(row,int):
            return step(row)
        raw,x,off=sites[row]
        if not (vm.xmm[x]==0):
            raise AssertionError()
        data=vm.memory.bytes_at(vm.regs[cpu.RSI]+vm.regs[cpu.RDI]+off,16)
        vm.xmm[x]=int.from_bytes(bytes(255 if b>=128 else 0 for b in data),'little')
        return row+len(raw)//2
    vm.step=run

def fixtures():
    rng=random.Random(3925)
    for size in (4,8,16,32,64,128):
        cap=size-1 if size<16 else size*7//8
        for n in sorted({0,cap//4,cap//2-1}):
            for i in range(8):
                head=bytearray(152)
                struct.pack_into('<7Q',head,96,n,rows,n,table+size*8,size-1,0,n)
                body=bytearray(n*152)
                buf=bytearray([173])* (8*size)+bytearray([255])*(size+16)
                for j,slot in enumerate(rng.sample(range(size),cap)):
                    tag=128
                    if j<n:
                        h=rng.getrandbits(64)
                        if i%2:
                            h |= size-1
                        tag=h>>57
                        struct.pack_into('<Q',body,j*152+120,h)
                        struct.pack_into('<Q',buf,8*(size-slot-1),j)
                    buf[size*8+slot]=buf[size*8+16+(slot-16)%size]=tag
                yield head+body+buf

def analyze(inputs,patches=None):
    vm=cpu.Machine(image,patches=patches)
    lanes(vm)
    mem=vm.memory
    def copy(m):
        dst=m.regs[cpu.RDI]
        mem.put_bytes(dst,mem.bytes_at(m.regs[cpu.RSI],m.regs[cpu.RDX]))
        m.regs[cpu.RAX]=dst
    vm.slots={0x64df568:copy}
    mem.statics[0x64df568]=0x64df568
    for data in inputs:
        mem.reset(0xa000)
        n=struct.unpack_from('<Q',data,112)[0]
        end=152+n*152
        mem.put_bytes(ledger,data[:152])
        if n:
            mem.put_bytes(rows,data[152:end])
        mem.put_bytes(table,data[end:])
        vm.run(0x3edb5d0,{cpu.RDI:ledger+120,cpu.RSI:1,cpu.RDX:rows,cpu.RCX:n,cpu.R8:1})
        yield mem.bytes_at(ledger,152)+mem.bytes_at(table,len(data)-end)
    if not patches:
        if not ({0x3edb642,0x3edb7d1,0x3edb924,0x3edb977,0x3edb9ba,0x3edb87b}<=vm.seen):
            raise AssertionError()

if __name__=='__main__':
    inputs=list(fixtures())
    expected=list(analyze(inputs))
    actual=subprocess.check_output(['work/vrprobe'],input=b''.join(inputs))
    for name,data in [('inputs',b''.join(inputs)),('static',b''.join(expected)),('Rust',actual)]:
        print(name,len(inputs),len(data),hashlib.sha256(data).hexdigest())
    if not (actual==b''.join(expected)):
        raise AssertionError()
    for va in (0x3edb7d4,0x3edb903):
        if not (cpu.Machine(image).read_code(va,1)==bytes([57])):
            raise AssertionError()
        diff=sum(a!=b for a,b in zip(expected,analyze(inputs,{va:58}),strict=True))
        if not (diff):
            raise AssertionError()
        print(hex(va),'57 -> 58',diff,'changed')
