"""Static landing-pad replay. Inject an exception only at the error calls."""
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


pads = {site: landing(base, site) for base, site in (
    (0x3d3a240, 0x3d3a329), (0x3da7c40, 0x3da7c8a), (0x3da7c40, 0x3da7cf4), (0x44e6c40, 0x44e6d52), (0x44e6c40, 0x44e6c88))}

for start in (0x44e6c40, 0x44e1830, 0x3da7c40, 0x3d3a240, 0x3d93f40, 0x3d8fae0):
    a, b = image.exact_fde(start)
    off = image.offset(a)
    print('FDE', hex(a), hex(b), image.blob[off:off+b-a].hex())


class Resume(Exception):
    pass


def observe(n, cap, fail, lc, patches=None):
    h = v.Harness(image, rel, patches)
    events = []
    m = h.m
    step = m.step
    exception = 0x12345678

    def malloc(cpu):
        size = cpu.regs[x.RDI]
        cpu.regs[x.RAX] = 0 if len(h.allocs) == fail else h._alloc(size)

    def release(cpu):
        assert cpu.regs[x.RDX] == 0
        events.append(f'free={cpu.regs[x.RDI]:x}/{cpu.regs[x.RSI]}')

    def dispatch(row):
        if row.va == 0x44e6d52:
            assert m.get(row.a, 8) == rel[0x64df490]
            assert (m.regs[x.RDI], m.regs[x.RSI]) == (8, 120)
            m.regs[x.RAX] = exception
            return pads[row.va]
        if row.va in (0x3d3a329, 0x3da7c8a):
            assert row.op == 'calli' and m.get(row.a, 8) == rel[v.SLOT_ALLOC_ERR]
            pair = m.regs[x.RDI], m.regs[x.RSI]
            print("handler", hex(row.va), pair)
            if n > limit:
                assert pair[0] == 0
            else:
                assert pair == ((8, 40*n) if fail == 1 else (1, 32))
            m.regs[x.RAX] = exception
            return pads[row.va]
        if row.va == 0x3d3a35a:
            assert row.target == 0x63f0a50 and m.regs[x.RDI] == exception
            # Restore the fold frame per prologue, then resume at the caller pad.
            m.regs[x.RSP] += 56
            for reg in (x.RBX, x.R12, x.R13, x.R14, x.R15, x.RBP):
                m.regs[reg] = m.pop()
            assert m.pop() == 0x3da7cf9
            m.regs[x.RAX] = exception
            return pads[0x3da7cf4]
        if row.va in (0x3da7d3c, 0x3da7d56):
            assert row.target == 0x63f0a50 and m.regs[x.RDI] == exception
            m.regs[x.RSP] += 80
            for reg in (x.RBX, x.R12, x.R13, x.R14, x.R15):
                m.regs[reg] = m.pop()
            assert m.pop() == 0x44e6c8d
            m.regs[x.RAX] = exception
            return pads[0x44e6c88]
        if row.va == 0x44e6ddf:
            assert row.target == 0x63f0a50 and m.regs[x.RDI] == exception
            raise Resume
        if row.va == 0x3d3a33c:
            dest = m.regs[x.RAX]
            pc = step(row)
            length, = struct.unpack('<Q', h.mem.bytes_at(dest, 8))
            events.append(f'len={length}')
            return pc
        return step(row)

    m.step = dispatch
    for slot, fn in [(v.SLOT_MALLOC, malloc), (v.SLOT_FREE, release)]:
        m.calls[rel[slot]] = m.slots[rel[slot]] = fn
    h.mem.put_bytes(v.REQ_ADDR, struct.pack('<7Q', lc, label, min(lc,21), cap, v.VEC_ADDR, n, 0))
    h.mem.put_bytes(v.VEC_ADDR, bytes(min(n, 32)*32))
    h.mem.put_bytes(v.OUT_ADDR, b'\xa5'*40)
    try:
        m.run(0x44e6c40, {x.RDI: v.OUT_ADDR, x.RSI: v.REQ_ADDR})
    except Resume:
        assert h.mem.bytes_at(v.OUT_ADDR, 40) == b'\xa5'*40
        return ' '.join(events)
    raise AssertionError('expected resume')


limit = ((1 << 63)-1)//40
label = v.VEC_ADDR-256
cases = [(n, n+3, fail, lc) for n in (1, 3, 8, 32) for fail in range(n+2)
         for lc in (0, 29)]
cases += [(0, cap, 0, lc) for cap in (0, 7) for lc in (0, 21)]
cases += [(n, n, 1, 27) for n in (limit, limit+1)]
inputs, expected = [], []
for n, cap, fail, lc in cases:
    inputs.append(f'{n} {cap} {v.VEC_ADDR} {v.ALLOC_START} {fail} {lc} {label}\n')
    result = ('CapacityOverflow' if n > limit else
              'Allocation { alignment: 8, bytes: 120 }' if fail == 0 else
              f'Allocation {{ alignment: 8, bytes: {40*n} }}' if fail == 1 else
              'Allocation { alignment: 1, bytes: 32 }')
    expected.append(f' {observe(n, cap, fail, lc)} Err({result})'.replace('  Err',' Err'))
    print(inputs[-1].strip(), expected[-1])
for va, byte, fail in [(0x44e6dd3, 4, 0), (0x44e6d7b, 119, 4),
                       (0x44e185b, 24, 1), (0x3d3a34e, 4, 3)]:
    case = (3, 6, fail, 29)
    changed = observe(*case, {va: byte})
    assert changed != observe(*case)
    print('mutation', hex(va), byte, case, changed)
for exe in sys.argv[1:]:
    actual = subprocess.check_output([exe], input=''.join(inputs), text=True).splitlines()
    for i, (got, want) in enumerate(zip(actual, expected, strict=True)):
        assert got == want, (i, got, want)
    print(Path(exe).name, 'equal', len(actual), 'of', len(expected))
