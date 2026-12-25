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
sites = [0x169e3b3, 0x169e3c4, 0x169e445, 0x169e49d, 0x169e4c6]
pads = [landing(entry, site) for site in sites]
assert pads == [0x169e57e, 0x169e57e, 0x169e51d, 0x169e580, 0x169e53d]
assert rel[0x64e0140] == entry
for start in (0x44e6c40, entry, 0x169dbf0, 0x169c7c0, 0x169c590):
    a, b = image.exact_fde(start)
    off = image.offset(a)
    print('FDE', hex(a), hex(b), image.blob[off:off+b-a].hex())


class Resume(Exception):
    pass


def observe(n, stage, patches=None):
    h = v.Harness(image, rel, patches)
    m = h.m
    h.mem.put_bytes(v.REQ_ADDR, struct.pack('<7Q', 21, v.VEC_ADDR-256, 21, n, v.VEC_ADDR, n, 42))
    h.mem.put_bytes(v.VEC_ADDR-256, b'invalidateWithdrawals')
    h.mem.put_bytes(v.VEC_ADDR, bytes(32*n))
    step = m.step
    args, frees, visits = [], [], []
    exception = 0x23579ace

    def trace(ins):
        if ins.va == 0x44e6cfd:
            assert m.get(ins.a, 8) == entry
        if ins.va == sites[stage] and not args:
            sp = m.regs[x.RSP]
            read = h.mem.read
            base = read(sp+56, 8)
            assert [read(sp+i, 8) for i in (48, 64)] == [3, 3]
            assert [read(base+i, 4) for i in (0, 32, 64)] == [2, 4, 0]
            child = read(base+48, 8)
            assert read(base+40, 8) == read(base+56, 8) == n
            assert all(read(child+32*i, 8) == 1 << 32 for i in range(n))
            words = cap = 0
            if stage == 2:
                words, cap = read(sp+32, 8), read(sp+24, 8)
                assert cap == 192+32*n and h.allocs[words] == 32*cap
            args.extend([base, child, n, words, cap, stage])
            m.regs[x.RAX] = exception
            return pads[stage]
        if args and ins.va == 0x169e54d:
            visits.append(m.regs[x.RDI]-args[0])
        if ins.va in (0x169e573, 0x169e590):
            assert ins.target == 0x63f0a50 and m.regs[x.RDI] == exception
            assert ins.va == (0x169e573 if stage == 4 else 0x169e590)
            raise Resume
        return step(ins)

    def release(cpu):
        if args:
            assert cpu.regs[x.RDX] == 0
            frees.append(f' {cpu.regs[x.RDI]:x}/{cpu.regs[x.RSI]}')

    m.step = trace
    addr = rel[v.SLOT_FREE]
    m.calls[addr] = m.slots[addr] = release
    try:
        m.run(0x44e6c40, {x.RDI: v.OUT_ADDR, x.RSI: v.REQ_ADDR})
    except Resume:
        assert visits == ([64] if stage == 4 else [])
        return ' '.join(map(str, args))+'\n', ''.join(frees)
    raise AssertionError('resume missing')


inputs, expected = [], []
for n in (0, 1, 2, 7, 17, 32):
    for stage in range(5):
        row, result = observe(n, stage)
        inputs.append(row)
        expected.append(result)
        print(row.strip(), '=>', result)
for va, byte, stage in [(0x169e532, 4, 2), (0x169e564, 4, 4),
                        (0x169dc46, 4, 0), (0x169dc2d, 1, 3)]:
    row, result = observe(7, stage, {va: byte})
    assert row == inputs[15+stage] and result != expected[15+stage]
    print('mutation', hex(va), byte, result)
for exe in sys.argv[1:]:
    actual = subprocess.check_output([exe], input=''.join(inputs), text=True).splitlines()
    for i, (got, want) in enumerate(zip(actual, expected, strict=True)):
        assert got == want, (i, got, want)
    print(Path(exe).name, 'equal', len(actual), 'of', len(expected))
