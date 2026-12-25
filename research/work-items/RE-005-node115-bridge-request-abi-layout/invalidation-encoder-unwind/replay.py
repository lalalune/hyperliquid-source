"""Static landing-pad replay. Inject an exception only at encoder and outer drop calls."""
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


entry = 0x44e6c40
encode = 0x44e6cfd
drop = 0x44e6d1d
pads = {site: landing(entry, site) for site in (encode, drop)}
assert pads == {encode: 0x44e6d5a, drop: 0x44e6d8a}
for start in (entry, 0x44e3500, 0x3d8fae0):
    a, b = image.exact_fde(start)
    off = image.offset(a)
    print('FDE', hex(a), hex(b), image.blob[off:off+b-a].hex())
for pc, dest in [(0x4526c36, entry), (0x44e6d60, 0x44e3500),
                 (drop, 0x3d8fae0), (0x44e352d, 0x3d8fae0), (0x44e6d9c, 0x3d8fae0)]:
    raw = image.blob[image.offset(pc):image.offset(pc)+5]
    assert raw[0] == 232 and pc+5+int.from_bytes(raw[1:], 'little', signed=True) == dest
    print('call', hex(pc), raw.hex(), hex(dest))


class Resume(Exception):
    pass


def observe(row, patches=None):
    n, cap, ptr, heap, lc, label, length, nonce, stage = row
    h = v.Harness(image, rel, patches)
    h.heap = heap
    m = h.m
    h.mem.put_bytes(v.REQ_ADDR, struct.pack('<7Q', lc, label, length, cap, ptr, n, nonce))
    h.mem.put_bytes(label, b'invalidateWithdrawals')
    if n:
        h.mem.put_bytes(ptr, bytes((37*i+97*j) % 256 for i in range(n) for j in range(32)))
    before, after, visits = [], [], []
    index = 0
    injected = False
    step = m.step
    exception = 0x23579ace

    def trace(ins):
        nonlocal injected, index
        if ins.va == encode:
            assert m.get(ins.a, 8) == rel[0x64e0140] == 0x169e350
        if ins.va == drop:
            index += 1
        if ins.va in pads and index == stage:
            assert not injected
            injected = True
            m.regs[x.RAX] = exception
            return pads[ins.va]
        if injected and ins.va == 0x3d8fae0:
            visits.append(h.mem.read(m.regs[x.RDI], 1))
        if ins.va == 0x44e6ddf:
            assert injected and ins.target == 0x63f0a50 and m.regs[x.RDI] == exception
            raise Resume
        return step(ins)

    def release(cpu):
        assert cpu.regs[x.RDX] == 0
        (after if injected else before).append(f' free={cpu.regs[x.RDI]:x}/{cpu.regs[x.RSI]}')

    m.step = trace
    addr = rel[v.SLOT_FREE]
    m.calls[addr] = m.slots[addr] = release
    try:
        m.run(entry, {x.RDI: v.OUT_ADDR, x.RSI: v.REQ_ADDR})
    except Resume:
        if not patches:
            assert visits == [[6, 8]+[1]*n+[4], [8]+[1]*n+[4], [4], []][stage]
        print('prior', ''.join(before), 'remaining', visits, ''.join(after))
        # Probe constructs the input, then compares only the landing pad suffix.
        return (before[0] if cap else '') + ' |' + ''.join(after)
    raise AssertionError('resume missing')


cases = [(n, n+extra, v.VEC_ADDR, v.ALLOC_START, lc, v.VEC_ADDR-256,
          min(lc, 21), 2**64-1, stage)
         for n in (0, 1, 2, 7, 17, 32)
         for lc, extra in [(0, 0), (21, 0), (31, 7)]
         for stage in range(4)]
inputs, expected = [], []
for row in cases:
    inputs.append(' '.join(map(str, row))+'\n')
    expected.append(observe(row))
    print(inputs[-1].strip(), expected[-1])
for va, byte, stage in [(0x44e3542, 2, 0), (0x44e6d7b, 119, 2),
                        (0x3d8fb0b, 24, 0), (0x3d8fbb4, 2, 1), (0x44e6d93, 117, 1)]:
    i = 32+stage
    changed = observe(cases[i], {va: byte})
    assert changed != expected[i]
    print('mutation', hex(va), byte, changed)
for exe in sys.argv[1:]:
    actual = subprocess.check_output([exe], input=''.join(inputs), text=True).splitlines()
    for i, (got, want) in enumerate(zip(actual, expected, strict=True)):
        assert got == want, (i, got, want)
    print(Path(exe).name, 'equal', len(actual), 'of', len(expected))
