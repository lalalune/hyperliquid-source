"""Aggregate sizing from the request encoder, using synthetic normalized boundaries."""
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


entry = 0x169e350
assert rel[0x64e0140] == entry
for start in (0x44e6c40, entry, 0x169e650, 0x169e6d0):
    a, b = image.exact_fde(start)
    off = image.offset(a)
    print('FDE', hex(a), hex(b), image.blob[off:off+b-a].hex())
off = image.offset(0x47b784)
print('tail table', image.blob[off:off+20].hex())
locations = {0x6408dd0: 'Head', 0x6408de8: 'Tail', 0x6408db8: 'Total'}
print('overflow slot', hex(rel[0x64df520]), locations)


class Stop(Exception):
    pass


def observe(fields, count=None, patches=None):
    h = v.Harness(image, rel, patches)
    m = h.m
    mem = h.mem
    if count is not None:
        mem.put_bytes(v.REQ_ADDR, struct.pack('<7Q', 21, v.VEC_ADDR-256, 21,
                                              count, v.VEC_ADDR, count, 42))
        mem.put_bytes(v.VEC_ADDR-256, b'invalidateWithdrawals')
        mem.put_bytes(v.VEC_ADDR, bytes(32*count))
    step = m.step
    result = []
    calls = []

    def trace(ins):
        if ins.va == 0x44e6cfd:
            assert m.get(ins.a, 8) == entry
        if ins.va == 0x169e371 and count is None:
            # Replace only normalization to reach large boundaries without payloads.
            mem.put_bytes(m.regs[x.RDI], struct.pack('<3Q', len(fields), v.VEC_ADDR, len(fields)))
            for i, field in enumerate(fields):
                tag = {'s': 0, 'd': 2}[field[0]]
                mem.put_bytes(v.VEC_ADDR+32*i, struct.pack('<II24x', tag, int(field[1:])))
            return ins.next
        if ins.va in (0x169e3b3, 0x169e3c4):
            p = m.regs[x.RDI]
            tag = mem.read(p, 4)
            size = mem.read(p+24, 8) if tag == 4 else mem.read(p+4, 4)
            calls.append({0: 's', 2: 'd', 4: 'a'}[tag]+str(size))
        if ins.va == 0x169e50c:
            assert m.get(ins.a, 8) == rel[0x64df520]
            result.append(locations[m.regs[x.RDI]])
            raise Stop
        if ins.va == 0x169e3f2:
            assert m.get(ins.a, 8) == rel[v.SLOT_MALLOC]
            result.append(f'{m.regs[x.R15]} {m.regs[x.RDI]}')
            raise Stop
        if ins.va == 0x169e445:
            assert mem.read(m.regs[x.RDI], 8) == 0 and mem.read(m.regs[x.RDI]+8, 8) == 1
            result.append('0 0')
            raise Stop
        return step(ins)

    m.step = trace
    try:
        m.run(entry if count is None else 0x44e6c40, {x.RDI: v.OUT_ADDR, x.RSI: v.REQ_ADDR, x.RDX: 0})
    except Stop:
        order = [field for field in fields for _ in range(2)]
        assert calls == order[:len(calls)]
        if not patches and result[0] not in ('Head', 'Tail'):
            assert calls == order
        print('normalized' if count is None else 'request', fields, calls, result[0])
        return result[0]
    raise AssertionError('missing allocation or overflow')


inputs, expected = [], []


def check(fields, count=None):
    inputs.append(' '.join(fields)+'\n')
    expected.append(observe(fields, count))


for n in (0, 1, 2, 7, 17, 32):
    check(['d2', f'a{n}', 's1'], n)
check([])
check(['s0'])
check(['d2', 's1', 's1', 's1', 's1'])
limit = (1 << 27)-1
for a in ('s', 'd'):
    for b in ('s', 'd'):
        for delta in (0, 1, 2, 3):
            for small in (0, 1, 2, 3):
                check([a+str(limit-delta), b+str(small)])
check([f'd{limit}', 'd1', f's{limit}'])
check([f's{limit}', f'd{limit}', 'd1'])
assert set(locations.values()) <= set(expected)
# A reversed carry test can fail early with the same diagnostic. Retain this blind spot.
collision = [f"s{limit}", "s1"]
assert observe(collision, patches={0x169e3bc: 0x83}) == observe(collision) == "Head"
for va, byte, fields in [(0x169e3ee, 4, ['s1']), (0x169e3bc, 0x83, ["s1", "s1"]),
                         (0x169e3cc, 0x83, ["d1", "d1"]),
                         (0x169e3de, 0x83, ["d1"])]:
    print('mutation', hex(va), byte)
    assert observe(fields, patches={va: byte}) != observe(fields)
for exe in sys.argv[1:]:
    actual = subprocess.check_output([exe], input=''.join(inputs), text=True).splitlines()
    for i, (got, want) in enumerate(zip(actual, expected, strict=True)):
        assert got == want, (i, got, want)
    print(Path(exe).name, 'equal', len(actual), 'of', len(expected))
