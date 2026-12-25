"""Follow the two iterator error paths in both linked ELFs. Run at repo root."""
import runpy
import struct
from pathlib import Path

base = Path(__file__).resolve().parent.parent
joint = runpy.run_path(str(base / 'member-map-iterator-2387b20/check.py'))
elf, exe, read, check, rel32, records, hv = (
    joint[k] for k in ('elf', 'exe', 'read', 'check', 'rel32', 'records', 'hv')
)


def relatives(image):
    section = image.get_section_by_name('.rela.dyn')
    check(section['sh_entsize'] == 24)
    return {va: value for va, info, value in struct.iter_unpack('<QQq', section.data())
            if info == 8}  # symbol zero, R_X86_64_RELATIVE


def walk(image, start):
    pointers = relatives(image)
    body = read(image, start, 534)
    sites = []
    for off in (507, 522):
        loc = rel32(body, start, off)
        got = rel32(body, start, off + 6)
        raw = read(image, loc, 24)
        zero, length, line, col = struct.unpack('<QQII', raw)
        check(zero == 0 and length == 95)
        path = read(image, pointers[loc], length)
        print('site', hex(start+off-3), hex(loc), raw.hex(), hex(pointers[loc]),
              path, line, col, hex(got), hex(pointers[got]))
        sites.append((raw, path, pointers[got]))
    check(sites[0][2] == sites[1][2])
    unwrap = sites[0][2]
    code = read(image, unwrap, 25)
    msg = rel32(code, unwrap, 10)
    panic_slot = rel32(code, unwrap, 21)
    panic = pointers[panic_slot]
    text = read(image, msg, 43)
    print('unwrap', hex(unwrap), code.hex(), hex(msg), text, hex(panic_slot), hex(panic))
    inner = read(image, panic, 18)
    fmt_slot = rel32(inner, panic, 14)
    fmt = pointers[fmt_slot]
    print('panic', hex(panic), inner.hex(), hex(fmt_slot), hex(fmt))
    formatter = read(image, fmt, 44)
    last = rel32(formatter, fmt, 40)
    print('formatter', hex(fmt), formatter.hex(), hex(last), hex(pointers[last]))
    return [s[:2] for s in sites], text, (unwrap, panic, fmt), (code, inner, formatter)


target = walk(elf, 0x2387b20)
local = walk(exe, hv)
check(target[:2] == local[:2])
check(target[0][0] != local[0][1])
check(target[1] == b'called `Option::unwrap()` on a `None` value')
for va, suffix in zip(local[2], ('6option13unwrap_failed','9panicking5panic','9panicking9panic_fmt')):
    sym, = [s for s in exe.get_section_by_name('.symtab').iter_symbols()
            if s['st_value'] == va and s.name.endswith(suffix)]
    check(sym['st_size'] == len(local[3][local[2].index(va)]))
    print(sym.name, sym['st_size'])
for i, (size, offsets) in enumerate(((25, (10, 21)), (18, (14,)), (44, (40,)))):
    va = target[2][i]
    check(sum(r['start'] == va and r['end'] == va+size for r in records) == 1)
    a, b = target[3][i], local[3][i]
    fields = {x+j for x in offsets for j in range(4)}
    diff = {j for j in range(size) if a[j] != b[j]}
    check(diff <= fields)
    print('FDE', hex(va), size, 'raw equal', size-len(diff), 'unmasked equal', size-len(fields))
    for j in range(size):
        if j not in fields:
            bad = bytearray(b)
            bad[j] ^= 1
            check(any(bad[k] != a[k] for k in range(size) if k not in fields))
print('swapped locations and all unmasked single-byte low-bit changes rejected')
