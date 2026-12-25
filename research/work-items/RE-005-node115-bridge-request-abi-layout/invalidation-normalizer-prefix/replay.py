"""Static encoder cleanup. LSDA reader adapted from sibling encoder-unwind."""
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, 'research/work-items/RE-011-node115-bridge-request-abi-emulation')
import verify as v
import x86_115 as x
from fde_extents import eh_frame_records, uleb

image = v.load_image()
rel = image.relative()
frames = {r['start']: r for r in eh_frame_records(image.blob)[1]}


def landing(base, site):
    va = frames[base]['lsda']
    off = image.offset(va)
    data = image.blob[off:off+128]
    assert data[0] == 255 and data[1] in (155, 255)
    i = 2 if data[1] == 255 else 3
    assert data[i] == 1
    size, i = uleb(data, i+1, len(data))
    end = i+size
    while i < end:
        start, i = uleb(data, i, end)
        length, i = uleb(data, i, end)
        pad, i = uleb(data, i, end)
        action, i = uleb(data, i, end)
        if start <= site-base < start+length:
            assert action == 0 and pad != 0
            print('LSDA', hex(va), data[:end].hex(), hex(site), '->', hex(base+pad))
            return base+pad
    raise AssertionError('missing cleanup')


entry = 0x169e350
pad = landing(0x169c190, 0x169c216)
assert pad == 0x169c28f and rel[0x64e0140] == entry
for start in (0x44e6c40, entry, 0x169c190, 0x169dcc0, 0x169c7c0):
    a, b = image.exact_fde(start)
    off = image.offset(a)
    print('FDE', hex(a), hex(b), image.blob[off:off+b-a].hex())
print('release', hex(v.SLOT_FREE), hex(rel[v.SLOT_FREE]))
class Resume(Exception):
    pass


def observe(n, stage, index=0, patches=None):
    h = v.Harness(image, rel, patches)
    m = h.m
    h.mem.put_bytes(v.REQ_ADDR, struct.pack('<7Q', 21, v.VEC_ADDR-256, 21, n, v.VEC_ADDR, n, 42))
    h.mem.put_bytes(v.VEC_ADDR-256, b'invalidateWithdrawals')
    h.mem.put_bytes(v.VEC_ADDR, bytes(32*n))
    step = m.step
    args, events, outer = [], [], []
    exception = 0x23579ace

    def trace(ins):
        if ins.va == 0x44e6cfd:
            assert m.get(ins.a, 8) == entry
        if ins.va in (0x169e371, 0x169ddac):
            assert ins.target == 0x169c190
        if ins.va == 0x169c216:
            assert ins.target == 0x169dcc0
            sp = m.regs[x.RSP]
            if not outer:
                outer.append(sp)
            inner = sp != outer[0]
            i = m.regs[x.RBP]
            if (inner, i) == (stage == 3, index if stage == 3 else stage):
                read = h.mem.read
                base = read(sp+8, 8)
                assert read(sp, 8) == (n if inner else 3)
                assert h.allocs[base] == 32*read(sp, 8)
                child = 0
                if stage == 2:
                    assert read(base+32, 4) == 4
                    assert read(base+40, 8) == read(base+56, 8) == n
                    child = read(base+48, 8)
                args.extend([base, child, n, stage, index])
                m.regs[x.RAX] = exception
                return pad
        if ins.va == 0x169c7f9 and args:
            events.append(f' v{m.regs[x.R15]-32:x}')
        if ins.va == 0x169c2a2:
            assert ins.target == 0x63f0a50 and m.regs[x.RDI] == exception
            raise Resume
        return step(ins)

    def release(cpu):
        if args:
            assert cpu.regs[x.RDX] == 0
            events.append(f' f{cpu.regs[x.RDI]:x}/{cpu.regs[x.RSI]}')

    m.step = trace
    addr = rel[v.SLOT_FREE]
    m.calls[addr] = m.slots[addr] = release
    try:
        m.run(0x44e6c40, {x.RDI: v.OUT_ADDR, x.RSI: v.REQ_ADDR})
    except Resume:
        assert args
        return ' '.join(map(str, args))+'\n', ''.join(events)
    raise AssertionError('resume missing')


inputs, expected = [], []
for n in (0, 1, 2, 7, 17, 32):
    for stage, index in [(i, 0) for i in range(3)] + [(3, j) for j in range(n)]:
        row, result = observe(n, stage, index)
        inputs.append(row)
        expected.append(result)
        print(row.strip(), '=>', result)
for va, byte in [(0x169c816, 4), (0x169c7fd, 1), (0x169c7f3, 0)]:
    row, result = observe(7, 2, patches={va: byte})
    assert result != expected[inputs.index(row)]
    print('mutation', hex(va), byte, result)
for exe in sys.argv[1:]:
    actual = subprocess.check_output([exe], input=''.join(inputs), text=True).splitlines()
    for i, (got, want) in enumerate(zip(actual, expected, strict=True)):
        assert got == want, (i, got, want)
    print(Path(exe).name, 'equal', len(actual), 'of', len(expected))
