"""Static shared-insert prefixes. No target mapped as executable."""
import hashlib
import itertools
import struct
import subprocess
import sys
import capstone
import book_insert_ring_115 as b

image = b.load_image()
digest = lambda x: hashlib.sha256(x).hexdigest()
print("RE-006 #3915", b.SHA256, sys.version.split()[0], capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
hdr, rows, order, level, total, vec, dst = [b.HEAP_BASE + n*4096 for n in range(1,8)]
args = {b.RDI: hdr, b.RSI: order, b.RDX: 0x1234567887654321,
        b.RCX: vec, b.R8: total, b.R9: level}
mask = (1 << 64)-1
stack = b.STACK_TOP-256


def body(va):
    start, end = image.exact_fde(va)
    offset = image.offset(start)
    raw = image.blob[offset:offset+end-start]
    print("FDE", hex(start), hex(end), hex(offset), digest(raw))
    return list(md.disasm(raw, va))


class Done(Exception):
    pass


class Prefix(b.Machine):
    def step(self, r):
        if r.va == va+0x1c8:
            raise Done
        return super().step(r)


def setup(m):
    mem = m.memory
    mem.statics[0x64df508] = 1234
    mem.statics[0x64e4ea8] = 1235
    m.slots[1235] = lambda _: events.append("overflow")

    def copy(cpu):
        a, c, n = [cpu.regs[k] for k in (b.RDI,b.RSI,b.RDX)]
        events.append((a,n))
        mem.copy(a,c,n)
        cpu.regs[b.RAX] = a
    m.slots[1234] = copy
    return mem


def put(mem, pos, *words):
    mem.put_bytes(pos, struct.pack("<"+"Q"*len(words), *words))


def check(data, flips):
    print("fixture", len(data), digest(data))
    subprocess.run([sys.argv[1]], input=data, check=True)
    for at in flips:
        data[at] ^= 1
        res = subprocess.run([sys.argv[1]], input=data, stderr=subprocess.PIPE)
        assert res.returncode == 101 and b"assertion" in res.stderr
        data[at] ^= 1
    print("rejected single-bit corruptions", flips)


events = []
if __name__ == "__main__":
    data = bytearray()
    for twin, owner in enumerate(b.OWNERS):
        va = owner["insert"]
        sites = [i for i in body(owner["owner"]) if i.mnemonic == "call" and i.op_str == hex(va)]
        assert len(sites) == 2
        for i in sites + [i for i in body(va) if i.address < va+0x1c8]:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
        m = Prefix(image)
        mem = setup(m)
        hits = overflows = count = 0
        for tag, idx, link, size, old in itertools.product(
                [0,1,2,2**32+1], [0,1,2,mask], [0,1,2,2**32+2],
                [0,1,mask], [0,1,mask]):
            mem.reset(32768)
            events.clear()
            tail = (1, 83)
            put(mem, stack, tag, idx)
            put(mem, hdr, 2, rows, 2)
            put(mem, level+16, *tail)
            put(mem, total, old)
            put(mem, vec, 3, dst, 1)
            mem.put_bytes(order, bytes((count+7*k)%256 for k in range(272)))
            put(mem, order+224, size)
            for j in range(2):
                put(mem, rows+272*j, link, 31+j)
                put(mem, rows+272*j+240, 111+j)
            original = mem.bytes_at(order,272)
            try:
                m.run(va,args)
            except Done:
                pass
            else:
                raise AssertionError("missing cut")
            address, stride = events[-1]
            assert address == dst+stride and mem.read(vec+16,8) == 2
            assert events[:-1] == (["overflow"] if old+size > mask else [])
            overflows += len(events)-1
            hits += mem.read(order+16,8)
            data += struct.pack("<9Q",twin,*tail,tag,idx,args[b.RDX],old,stride,mem.read(total,8))
            data += mem.bytes_at(order,32)+original+mem.bytes_at(rows,544)+mem.bytes_at(address,77)
            count += 1
        print("cases hits overflow", count,hits,overflows)
    check(data,[56,64,72,88,920,944,996, (4*4*9+9)*997+936])
