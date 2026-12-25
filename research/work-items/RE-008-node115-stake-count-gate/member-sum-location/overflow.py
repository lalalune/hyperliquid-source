"""Compare linked overflow records and the edge into the known formatter."""
import runpy
import struct
from pathlib import Path

parent = Path(__file__).resolve().parent.parent
trace = runpy.run_path(str(parent / 'member-iterator-locations/trace.py'))
j = trace['joint']
read, rel32, check = (j[k] for k in ('read', 'rel32', 'check'))


def inspect(image, va, formatter):
    ptr = trace['relatives'](image)
    body = read(image, va, 511)
    loc = rel32(body, va, 501)
    slot = rel32(body, va, 507)
    raw = read(image, loc, 24)
    placeholder, length, line, col = struct.unpack('<QQII', raw)
    check((placeholder, length, line, col) == (0, 85, 204, 1))
    path = read(image, ptr[loc], length)
    print('location', hex(loc), raw.hex(), hex(ptr[loc]), path, line, col)
    fn = ptr[slot]
    code = read(image, fn, 25)
    msg = rel32(code, fn, 10)
    text = read(image, msg, 28)
    dest = rel32(code, fn, 21)
    print('helper', hex(slot), hex(fn), code.hex(), hex(msg), text, hex(dest), hex(ptr[dest]))
    check(ptr[dest] == formatter and text == b'attempt to add with overflow')
    return fn, raw + path + text, code


a, data, target = inspect(j['elf'], j['caller'], trace['target'][2][2])
b, rebuilt, local = inspect(j['exe'], j['cv'], trace['local'][2][2])
check(a == 0x1681da0 and data == rebuilt)
check(sum(r['start'] == a and r['end'] == a+25 for r in j['records']) == 1)
sym, = [s for s in j['exe'].get_section_by_name('.symtab').iter_symbols()
        if s['st_value'] == b and s.name.endswith('panic_const_add_overflow')]
check(sym['st_size'] == 25)
mask = set(range(10, 14)) | set(range(21, 25))
fixed = bytes(v for i, v in enumerate(target) if i not in mask)
check(bytes(v for i, v in enumerate(local) if i not in mask) == fixed)
print(sym.name, 'raw', sum(x == y for x, y in zip(target, local)), '/25 fixed', len(fixed))
for i in range(len(rebuilt)):
    bad = bytearray(rebuilt)
    bad[i] ^= 1
    check(data != bad)
print('rejected location, path and message mutations', len(data))
