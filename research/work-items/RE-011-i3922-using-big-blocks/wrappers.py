"""RE-011 #3922. Resolve the call displacements of sixteen from_trait instances."""
import re
import sys
import struct
from pathlib import Path
from verify import direct, digest, readers, require, unwind

# Link-time VAs: the poll, from_trait and its named-field visitor.
CHAINS = (
    (0x2d00290, 0x1d73050, 0x1f87830),
    (0x2cffd50, 0x1d73170, 0x1f970a0),
    (0x2d009f0, 0x1d734b0, 0x1f5cc20),
    (0x2d05000, 0x1d735d0, 0x1e94260),
    (0x2d058b0, 0x1d73840, 0x1f8bba0),
    (0x2d07e10, 0x1d73c80, 0x1ebbd40),
    (0x2cff780, 0x1d73eb0, 0x1f2ab10),
    (0x2d018b0, 0x1d75220, 0x1f4f020),
    (0x2d04540, 0x1d73290, 0x1f4cb80),
    (0x2d0b590, 0x1d733a0, 0x1e74760),
    (0x2d0a2e0, 0x1d73b60, 0x1f92200),
    (0x2d09990, 0x1d73da0, 0x1f16510),
    (0x2d0ab90, 0x1d74c50, 0x1f1ee60),
    (0x2d0d290, 0x1d74ee0, 0x1e64540),
    (0x2d0dfd0, 0x1d75000, 0x1e6e3c0),
    (0x2d03c50, 0x1d75110, 0x1ec4460),
)


def extract(directory):
    files = directory / 'objects'
    models = {m['role']: m for m in readers.Objects(files).functions()
              if m['role'].startswith('from_trait::<StrRead, at_')}
    found = {}
    for path in sorted(files.glob('*.o')):
        data = path.read_bytes()
        if b'from_trait' not in data or b'ParamsObject' not in data:
            continue
        obj = unwind.Object(data)
        for names, section, offset, size in obj.functions():
            for name in names:
                hit = re.search('10from_trait.*at_([0-9a-f]{7}).*ParamsObject', name)
                if not hit:
                    continue
                dest = int(hit[1], 16)
                model = models[f'from_trait::<StrRead, at_{dest:x}::ParamsObject>']
                body, fields = obj.body(section, offset, size)
                require(model['body'] == body.hex() and dest not in found, 'object association')
                require(fields == tuple((f['offset'], 4) for f in model['fields']), 'relocation widths')
                found[dest] = model, obj.frame(section, offset)
    require(set(found) == {d for _, _, d in CHAINS}, 'wrapper set')
    return found


def resolve(image, model, start, code):
    out = []
    for f in model['fields']:
        pos = f['offset']
        require(f['addend'] == -4 and f['kind'] in (4, 9), 'relocation')
        address = start + pos + 4 + struct.unpack_from('<i', code, pos)[0]
        if f['kind'] == 9:
            require(code[pos-2:pos] == b'\xff\x15' and address == 0x64df4a0, 'GOT')
            address = image.relative[address]
        else:
            require(code[pos-1] == 0xe8, 'direct call')
        out.append(address)
    return out


def check(a, b, baseline):
    built = extract(a)
    require(a.resolve() != b.resolve() and built == extract(b), 'two builds')
    image, target = readers.Image(), unwind.load_target()
    plain, = [m for m in readers.Objects(baseline / "objects").functions()
              if m['role'] == 'from_trait::<StrRead, at_1f4f020::ParamsObject>']
    print(readers.SHA)
    print("poll_call wrapper visitor_call visitor size raw fde lsda sites object_sha target_sha swapped_to siblings offsets")
    for poll, start, dest in sorted(CHAINS, key=lambda row: row[1]):
        model, frame = built[dest]
        body = bytes.fromhex(model['body'])
        code = image.read(start, image.fdes[start]-start, '.text')
        if dest == 0x1f4f020:
            old = bytes.fromhex(plain['body'])
            require(plain['fields'] == model['fields'] and len(old) == len(body), 'plain U256 fields')
            delta = [(i, x, y) for i, (x, y) in enumerate(zip(old, body)) if x != y]
            require(delta == [(80, 3, 2), (228, 3, 2)] and not readers.maps.same(plain, code),
                    'plain U256 unexpectedly compatible')
            print('plain U256', digest(old), delta)
        call, = direct(image, poll, start, 1)
        visitor, = direct(image, start, dest, 1)
        require(readers.maps.same(model, code), 'non-relocation difference')
        want = target.frame(start)
        require(not unwind.differences(frame, want) and frame['sites'] == want['sites']
                and frame['filters'] == want['filters'], 'frame')
        roles = [f['role'] for f in model['fields']]
        require(readers.stated(roles[0]) == dest and roles[1:] == [
            '_rjem_je_sdallocx', '<Deserializer<StrRead>>::peek_error',
            '_rjem_je_sdallocx', '_Unwind_Resume'], 'role')
        expected = [dest, 0x635de30, 0x1d75420, 0x635de30, 0x63f0a50]
        require(resolve(image, model, start, code) == expected, 'destinations')
        require(visitor == start + model['fields'][0]['offset'] - 1, 'visitor position')
        require(not readers.maps.same(model, code[:-1]), 'truncated')
        require(not readers.maps.same(model, bytes([code[0]^1])+code[1:]), 'opcode')
        siblings = [d for _, _, d in CHAINS if d != dest and built[d][0]['body'] == model['body']]
        other = siblings[0] if siblings else next(d for _, _, d in CHAINS
                                                if d != dest and len(built[d][0]['body']) == 2*len(code))
        bad = bytearray(code)
        struct.pack_into('<i', bad, visitor+1-start, other-visitor-5)
        require(readers.maps.same(model, bad) and resolve(image, model, start, bad) != expected, 'twin')
        require(unwind.differences(dict(frame, range=len(code)-1), want) == ['range'], 'short FDE')
        print(hex(call), hex(start), hex(visitor), hex(dest), len(code),
              sum(x == y for x, y in zip(body, code)), hex(want['fde']), hex(want['lsda_va']),
              len(want['sites']), digest(body), digest(code), hex(other), len(siblings), [f['offset'] for f in model['fields']])


if __name__ == '__main__':
    check(*map(Path, sys.argv[1:]))
