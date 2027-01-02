"""Static #115 reserve instruction analysis on synthetic ledger images."""
import hashlib
import random
import struct
import subprocess
import risk_position_update115 as cpu

if not __debug__:
    raise RuntimeError("requires assertions")
image = cpu.load_image()
ledger, rows, table, base = [cpu.HEAP_BASE + x for x in (0,4096,28000,32768)]

def cases():
    rng = random.Random(3925)
    for size in [1,4,8,16,32,64,128]:
        cap = size-1 if size <= 8 else size*7//8
        for n in sorted({cap//2,cap-1 if cap else 0,cap}):
            for i in range(8):
                head = bytearray(152)
                struct.pack_into('<7Q',head,96,n,rows,n,table+size*8,size-1,0,n)
                body = bytearray(n*152)
                old = bytearray(size*8)+bytearray([255])*(size+16)
                order = list(range(n))
                rng.shuffle(order)
                for j,index in enumerate(order):
                    h = rng.getrandbits(64)
                    if i%2:
                        h = (h & ~255) | 255
                    struct.pack_into('<Q',body,index*152+120,h)
                    struct.pack_into('<Q',old,(size-j-1)*8,index)
                    old[size*8+j] = old[size*8+16+((j-16)%size)] = h>>57
                for j in range(n,cap):
                    old[size*8+j] = old[size*8+16+((j-16)%size)] = 128
                yield head+body+old

def analyze(inputs,patches=None):
    vm = cpu.Machine(image,patches=patches)
    mem = vm.memory
    def alloc(m):
        length = m.regs[cpu.RDI]
        sizes.append(length)
        mem.put_bytes(base,bytes(length))
        m.regs[cpu.RAX] = base
    def fill(m):
        dest = m.regs[cpu.RDI]
        mem.put_bytes(dest,bytes([m.regs[cpu.RSI]&255])*m.regs[cpu.RDX])
        m.regs[cpu.RAX] = dest
    vm.slots = {0x64df480:alloc,0x64df750:fill}
    vm.calls = {0x3ddd030:lambda m: None}
    mem.statics.update({k:k for k in vm.slots})
    for data in inputs:
        mem.reset(0xa000)
        sizes = []
        n = struct.unpack_from('<Q',data,112)[0]
        mem.put_bytes(ledger,data[:152])
        mem.put_bytes(rows,data[152:152+n*152])
        mem.put_bytes(table,data[152+n*152:])
        vm.run(0x3edb5d0,{cpu.RDI:ledger+120,cpu.RSI:1,cpu.RDX:rows,cpu.RCX:n,cpu.R8:1})
        length, = sizes
        yield mem.bytes_at(ledger,152)+mem.bytes_at(base,length)
    if not patches:
        if not ({0x3edb635,0x3edb69c,0x3edbb2b,0x3edbb51,0x3edbc1d} <= vm.seen):
            raise AssertionError()

if __name__ == '__main__':
    inputs = list(cases())
    expected = list(analyze(inputs))
    actual = subprocess.check_output(['work/vrprobe'],input=b''.join(inputs))
    target = b''.join(expected)
    for name,data in [('inputs',b''.join(inputs)),('static',target),('Rust',actual)]:
        print(name,len(inputs),len(data),hashlib.sha256(data).hexdigest())
    if not (actual == target):
        raise AssertionError()
    for va,old,new in [(0x3edbb09,120,112),(0x3edbb69,57,58)]:
        if not (cpu.Machine(image).read_code(va,1)==bytes([old])):
            raise AssertionError()
        changed = sum(x!=y for x,y in zip(expected,analyze(inputs,{va:new}),strict=True))
        if not (changed):
            raise AssertionError()
        print(hex(va),old,'->',new,changed,'changed')
