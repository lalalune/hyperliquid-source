"""Feed a populated secondary tree to the existing offline #115 interpreter."""
import hashlib
import struct
import sys
from pathlib import Path

sys.path.insert(0, 'research/work-items/RE-008-node115-consensus-multistep-trace')
import verify as v

out = Path(sys.argv[1])
img = v.x.load_image()
print("RE-008 #3926", hashlib.sha256(img.blob).hexdigest())
helper = 0x57bbfd0
for start, end in [(helper, 0x57bc24c), (v.VOTE, 0x2e08745), (v.ADD_TX, 0x2e1b59f)]:
    assert img.fde(start) == (start, end)
    print("FDE", hex(start), hex(end))
for call in (0x2e081f9, 0x2e1ad86):
    pos = img.offset(call)
    assert img.blob[pos:pos+2] == b'\xff\x15'
    slot = call + 6 + struct.unpack_from('<i', img.blob, pos+2)[0]
    assert slot == 0x64e8688 and img.relative()[slot] == helper
    print("xref", hex(call), hex(slot), hex(helper))


def setup(patches=None):
    trace = v.Trace(img, patches)
    rows = [trace.step(f'J{i:02}', step, arg)
            for i, (_, step, arg) in enumerate(v.trace_i()[:3])]
    mem = trace.m.memory
    primary = v.STATE + 0x300
    saved = mem.bytes_at(primary, 24)
    trace.allow(('p', 'q'))
    secondary = mem.bytes_at(primary, 24)
    mem.put_bytes(primary, saved)
    mem.put_bytes(primary + 24, secondary)
    mem.write(primary + 0x38, 1, 1)
    return trace, rows, secondary


def sequence():
    trace, rows, secondary = setup()
    steps = [
        ('addtx', ('v1', 100, (1, 'q', ()))),
        ('addtx', ('v2', 110, (2, 'q', ((0xdc, 0), (0x86, 0))))),
        ('addtx', ('t1', 120, (3, 'q', ((0xdc, 0), (0xdc, 0))))),
        ('register', ('b1', 0, None, v.t(99, 900_000_000), ('t1',))),
        ('vote', None), ('vote', None)]
    for index, (step, arg) in enumerate(steps, 3):
        if index in (7, 8):
            trace.m.memory.put_bytes(v.STATE + 0x318, bytes(24) if index == 7 else secondary)
        rows.append(trace.step(f'J{index:02}', step, arg))
    assert {0x57bc1a6, 0x57bc1fa, 0x57bc232, 0x2e0860a} <= trace.m.seen
    data = v.render(v.FILES['trace.tsv'], rows)
    (out/'secondary.tsv').write_text(data)
    print(data, end='')


def check(trace, actions):
    mem = trace.m.memory
    result, descriptor, key, buf = [trace.take(n) for n in (64, 64, 32, 360*len(actions))]
    mem.put_bytes(result, b'\xaa'*64)
    mem.put_bytes(key, bytes(range(32)))
    mem.put_bytes(descriptor, struct.pack('<4Q', len(actions), buf, len(actions), 0)
                  + v.BROADCASTERS['q'])
    for i, (kind, subtype) in enumerate(actions):
        mem.write(buf + 360*i + 16, 8, kind)
        mem.write(buf + 360*i + 24, 1, subtype)
    x = v.x
    trace.m.run(helper, {x.RDI: result, x.RSI: v.STATE+0x300, x.RDX: key, x.RCX: descriptor})
    tag = mem.read(result, 1)
    assert tag in (38, 46)
    payload = v.BROADCASTERS['q'] + bytes(range(32)) if tag == 38 else b''
    assert mem.bytes_at(result+1, 63) == payload.ljust(63, b'\xaa')
    return tag


with v.local_forms():
    sequence()
    trace, _, _ = setup()
    cases = [[(k, 2)] for k in (0, 0x85, 0x86, 0xc1, 0xc2, 0xc3, 0xdb, 0xdc, 0xdd, 0xde,
                                  0x1000000dc, 0x1000000dd, 0x1000000c2, v.U64)]
    cases += [[(0xdc, 0), (0xc2, sub), (0xdd, 0)] for sub in (0, 1, 2, 3, 255)]
    cases += [[(0x86, 0), (0xdc, 0)], [(0xdd, 0), (0x86, 0)]]
    with (out/'selectors.tsv').open('w') as f:
        for actions in cases:
            row = ','.join(f'{k}/{s}' for k, s in actions) + '\t' + str(check(trace, actions))
            print(row)
            print(row, file=f)
    for site, actions in [(0x57bc200, [(0xc2, 2)]), (0x57bc1f3, [(0xdd, 0)])]:
        assert img.blob[img.offset(site)] == 2
        mutated, _, _ = setup({site: 1})
        before, after = check(trace, actions), check(mutated, actions)
        print('immediate 2->1', hex(site), actions, before, after)
        assert (before, after) == (46, 38)
