"""Interpret only the caller slice. Hooks are shared synthetic contracts."""
import hashlib
import itertools
import struct
import subprocess
import sys

sys.path.insert(0, 'tools')
import x86_115 as x

assert __debug__
sha = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
image = x.load_image(expected=sha)
assert image.exact_fde(0x5378220) == (0x5378220, 0x537aa59)
start, end = 0x5378a57, 0x5378de3
code = {r.va: r for r in x.decode_range(image, start, end)}
print(sha, 'FDE 5378220..537aa59', len(code), 'instructions in slice')
for r in code.values():
    if r.op == 'call':
        print('%x -> %x..%x' % (r.va, *image.exact_fde(r.target)))

H = 1 << 63
sp, rec, pair = x.STACK_TOP-4096, x.HEAP_BASE, x.HEAP_BASE+512
key = struct.pack('<Q', 95) + bytes(range(8, 240))
stops = {0x5379d60:'stop', 0x537a9a3:'faultLong', 0x537a9b2:'faultShort', end:'ready'}
headers = [(0, 8, 0, 0), (4, 100, 3, 3), (H, 321, 5, 0),
           (H, 456, 2, 1), (H, 0, 8, 1), (H, 0, 4, 0), (H, 678, 0, 2)]
cases = []
for tag, short, answers, a, b in itertools.product(
        [134, 95, 134+(1<<32)], [0, 1], [0, 1, 2], headers, headers):
    # Supply post-insertion headers. The synthetic write toggles the count bit.
    initial = list(a+b)
    initial[3+4*short] ^= 1
    cases.append([tag, short, answers, *initial])


def execute(m, case):
    tag, short, answers, *values = case
    mem = m.memory
    mem.reset(1024)
    mem.statics[0x64df508] = 123
    mem.put_bytes(sp+8, key)
    mem.put_bytes(sp+0x1d0, bytes([7])*32)
    mem.write(sp+0x110, 1, short)
    mem.put_bytes(rec, struct.pack('<Q', tag)+bytes([33])*232+struct.pack('<4Q', 1,777,0,1))
    mem.put_bytes(pair, struct.pack('<8Q', *values))
    m.regs = [x.POISON]*16
    m.regs[x.RSP], m.regs[x.R13], m.regs[x.RAX] = sp, rec, pair
    trace = []

    def args():
        return (m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX])

    def check(cpu):
        nonlocal answers
        p = args()[0]
        trace.append(f'?{mem.read(p+24,1)}:{mem.read(p+56,1)}')
        cpu.regs[x.RAX] = answers & 1
        answers >>= 1

    def insert(width):
        def run(cpu):
            dst, src, _ = args()
            assert mem.bytes_at(src,width) == bytes([7])*width
            trace.append('s' if width == 20 else 'l')
            mem.write(dst+24,1,mem.read(dst+24,1)^1)
        return run

    def clone(cpu):
        dst, src, _ = args()
        trace.append('K')
        mem.copy(dst,src,240)
        mem.write(dst+239,1,mem.read(dst+239,1)^255)

    def collection(width, tree):
        def run(cpu):
            dst, src, depth = args()
            if tree:
                trace.append(f'T{width}{src}:{depth}')
                mem.put_bytes(dst,struct.pack('<3Q',src+77,depth,9))
            else:
                trace.append(f'Q{width}'+mem.bytes_at(src,32).hex())
                mem.copy(dst,src,32)
                mem.write(dst+8,8,mem.read(dst+8,8)+123)
        return run

    m.calls = {0x5373ab0:check, 0x4dd7410:insert(20), 0x4dd0ad0:insert(32),
               0x542ddb0:clone, 0x5222d00:collection('Long',True),
               0x521b4d0:collection('Short',True), 0x5840bd0:collection('Long',False),
               0x584fa60:collection('Short',False)}
    m.slots = {123:lambda cpu: mem.copy(*args())}
    pc = start
    while pc not in stops:
        assert pc in code
        m.seen.add(pc)
        pc = m.step(m.cache[pc])
    result = stops[pc]
    if result == 'ready':
        output = bytearray(struct.pack('<Q',m.regs[x.R14])+mem.bytes_at(sp+0x770,264)
                           +mem.bytes_at(sp+0x110,8)+mem.bytes_at(sp+0x210,24))
        for offset in (240,272):
            if output[offset:offset+16] == struct.pack('<QQ',H,0):
                output[offset+16:offset+24] = bytes(8)
        result += output.hex()
    return ' '.join((''.join(trace),mem.bytes_at(rec,272).hex(),mem.bytes_at(pair,64).hex(),result))


def evaluate(patches):
    m = x.Machine(image, patches)
    m.cache = {pc:x.decode(m.read_code,pc) for pc in code}
    rows = [execute(m,c) for c in cases]
    print('visited',len(m.seen),'unvisited',*[hex(pc) for pc in sorted(code.keys()-m.seen)])
    return rows


expected = evaluate({})
stdin = ''.join(' '.join(map(str,c))+'\n' for c in cases)
actual = subprocess.check_output(['work/i3914-a/probe'],input=stdin,text=True).splitlines()
assert len(expected) == len(actual)
for c,left,right in zip(cases,expected,actual):
    assert left == right, (c,left[:120],right[:120],next((i for i,(a,b) in enumerate(zip(left,right)) if a!=b),None))
print('equal',len(actual),hashlib.sha256('\n'.join(actual).encode()).hexdigest())
for name in stops.values():
    sample = [s for s in actual if s.split()[-1].startswith(name)]
    assert sample
    print(name,len(sample),sample[0].split()[0],sample[0].split()[1][:16])
for addr, old, new in [(0x5378b6a,240,239),(0x5378c97,32,0),(0x5378c9d,56,24)]:
    assert image.blob[image.offset(addr)] == old
    changed = sum(a != b for a,b in zip(evaluate({addr:new}),actual))
    print('mutation %x %02x->%02x differences %d' % (addr,old,new,changed))
    assert changed
