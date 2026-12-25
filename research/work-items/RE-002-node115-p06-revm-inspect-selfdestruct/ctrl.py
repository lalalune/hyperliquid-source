import struct, sys
from pathlib import Path
for path in sorted(Path(sys.argv[1]).glob('*.rcgu.o')):
    obj = path.read_bytes()
    if obj[:4] != b'\x7fELF':
        continue
    e_shoff, = struct.unpack_from('<Q', obj, 40)
    size, count, names_at = struct.unpack_from('<HHH', obj, 58)
    sh = [struct.unpack_from('<IIQQQQIIQQ', obj, e_shoff + i * size) for i in range(count)]
    name = lambda t, at: obj[sh[t][4] + at:obj.index(b'\0', sh[t][4] + at)].decode()
    symtab = [i for i, s in enumerate(sh) if s[1] == 2]
    if not symtab:
        continue
    st = sh[symtab[0]]
    syms = []
    for i in range(st[5] // 24):
        n, info, _, shndx, value, length = struct.unpack_from('<IBBHQQ', obj, st[4] + 24 * i)
        label = name(st[6], n)
        if not label and 0 < shndx < count:
            label = name(names_at, sh[shndx][0])
        syms.append(label)
    for s in sh:
        if s[1] == 4:
            for at in range(s[4], s[4] + s[5], 24):
                off, info, add = struct.unpack_from('<QQq', obj, at)
                if 'inspect_selfdestruct' in syms[info >> 32]:
                    print(name(names_at, s[0]), '->', syms[info >> 32])
