from hashlib import sha256
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "root-growth"))
from growth import audit, base, entry, lookup, split, x


def slots(c):
    read = c.memory.read
    result = {}
    def visit(node, height):
        count = read(node+186, 2)
        for i in range(count):
            key = read(node+8+i*8, 8)
            assert key not in result
            result[key] = (height, node+96+i*8)
        if height:
            for i in range(count+1):
                visit(read(node+192+i*8, 8), height-1)
    visit(read(base+8, 8), 2)
    assert len(result) == 144
    return result


def update(c, key, bits, slot):
    trace = []
    step = c.step
    def observe(row):
        if row.va == 0x2dc16ca:
            addr = (c.regs[x.RAX]+8*c.regs[x.RDX]+16) % (1<<64)
            trace.append(c.memory.read(addr, 8))
        assert row.op not in ("call", "calli")
        return step(row)
    # Include header, ring, retired vector and all allocation gaps.
    end = max(c.blocks)+1024-base
    expected = c.memory.heap[:end]
    expected[slot-base:slot-base+8] = bits.to_bytes(8, "little")
    sp = x.STACK_TOP-0x400
    c.memory.copy(sp+0x60,base,32)
    c.memory.write(sp+0x30,8,bits)
    c.regs = [x.POISON]*16
    c.regs[x.RSP],c.regs[x.RBX],c.regs[13] = sp,key,0
    c.xmm[0] = x.POISON
    c.real.add(entry)
    pc = 0x2bdfca0
    for _ in range(1000):
        if pc == 0x2bdfcb6:
            break
        if pc not in c.cache:
            c.cache[pc] = x.decode(c.read_code,pc)
        row = c.cache[pc]
        if pc == 0x2bdfcb1:
            assert row.target == entry
            assert (c.regs[x.RDI],c.regs[x.RSI],c.xmm[0]) == (sp+0x60,key,bits)
            pc = step(row)
        else:
            assert 0x2bdfca0 <= pc < 0x2bdfcb1 or entry <= pc < 0x2dc17e2
            pc = observe(row)
    else:
        raise AssertionError("caller return")
    assert (c.regs[x.RSP],c.regs[13],c.regs[x.RBX]) == (sp,1,key)
    assert c.memory.bytes_at(sp+0x60,32) == c.memory.bytes_at(base,32)
    tag = c.regs[x.RAX]
    old = c.xmm[0] & ((1<<64)-1)
    assert tag == 1, "option"
    assert expected == c.memory.heap[:end], "storage"
    assert lookup(c,key) == [bits,*trace], "readback"
    return [old,*trace]


data = Path("work/i3919/occupied/out3").read_bytes()
lines = iter(data.splitlines())
counts = [0]*3
comparisons = 0
for edge in range(12):
    c = split(edge)
    audit(c)
    index = slots(c)
    for pattern in (0x7ff0000000000000, 1<<63, 0):
        for key in sorted(index):
            height,slot = index[key]
            bits = pattern | key
            previous = c.memory.read(slot,8)
            row = update(c,key,bits,slot)
            assert row[0] == previous
            assert [edge,key,bits,*row] == list(map(int,next(lines).split()))
            counts[height] += 1
            comparisons += len(row)-1
    audit(c)
    assert slots(c) == index
    root = c.memory.read(base+8,8)
    print("edge",edge,"root",c.memory.read(root+8,8),"final",
          sha256(c.memory.heap[:max(c.blocks)+1024-base]).hexdigest())
assert next(lines,None) is None and counts == [4752,396,36]
print("leaf internal root",*counts,"comparisons",comparisons,sha256(data).hexdigest())

for va,old,new,reason in [(0x2dc1715,1,0,"option"),(0x2dc1713,8,0,"storage"),
                          (0x2dc1709,0,8,"previous")]:
    c = split(5)
    assert c.read_code(va,1)[0] == old
    c.patches[va] = new
    c.cache.clear()
    slot = slots(c)[4224][1]
    previous = c.memory.read(slot,8)
    try:
        assert update(c,4224,123,slot)[0] == previous, "previous"
    except AssertionError as error:
        assert str(error) == reason
        print("rejected",hex(va),old,new,reason)
    else:
        raise AssertionError("mutant survived")
