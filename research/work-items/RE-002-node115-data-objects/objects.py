"""Minimal ELF relocatable-object reader: sections, symbols, RELA, ar archives."""
import struct

MERGE, STRINGS, ALLOC, EXEC = 0x10, 0x20, 2, 4


class Object:
    __slots__ = ('name', 'data', 'secs', 'syms', 'funcs', 'globals', '_rela', 'rela_of')

    def __init__(self, name, data):
        self.name, self.data = name, data
        shoff = struct.unpack_from('<Q', data, 40)[0]
        _, count, names = struct.unpack_from('<HHH', data, 58)
        if count == 0 and shoff:
            count = struct.unpack_from('<Q', data, shoff + 32)[0]
        if names == 0xffff:
            names = struct.unpack_from('<I', data, shoff + 40)[0]
        raw = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64 * i) for i in range(count)]
        table = raw[names][4]

        def text(base, at):
            return data[base + at:data.index(b'\0', base + at)].decode('utf-8', 'replace')
        # (name, type, flags, offset, size, entsize, align)
        self.secs = [(text(table, r[0]), r[1], r[2], r[4], r[5], r[9], r[8]) for r in raw]
        self.rela_of = {r[7]: i for i, r in enumerate(raw) if r[1] == 4}
        self._rela = {}
        self.syms, extended = [], None
        for r in raw:
            if r[1] == 18:
                extended = struct.unpack_from(f'<{r[5] // 4}I', data, r[4])
        for r in raw:
            if r[1] != 2:
                continue
            strings = raw[r[6]][4]
            for i in range(r[5] // 24):
                nm, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', data, r[4] + 24 * i)
                if shndx == 0xffff and extended:
                    shndx = extended[i]
                self.syms.append((text(strings, nm) if nm else '', info & 15, info >> 4, shndx, value, size))
        self.funcs = [(i, s) for i, s in enumerate(self.syms) if s[1] == 2 and 0 < s[3] < count and s[5]]
        self.globals = {s[0]: i for i, s in enumerate(self.syms) if s[0] and s[2] and 0 < s[3] < count}

    def body(self, sec):
        s = self.secs[sec]
        return bytes(s[4]) if s[1] == 8 else self.data[s[3]:s[3] + s[4]]

    def rela(self, sec):
        """Sorted (offset, type, symbol index, addend) of one section."""
        if sec not in self._rela:
            rows = []
            i = self.rela_of.get(sec)
            if i is not None:
                s = self.secs[i]
                rows = sorted((o, n & 0xffffffff, n >> 32, a) for o, n, a in
                              struct.iter_unpack('<QQq', self.data[s[3]:s[3] + s[4]]))
            self._rela[sec] = rows
        return self._rela[sec]


def archive(path):
    data = path.read_bytes()
    if data[:8] != b'!<arch>\n':
        yield path.name, data
        return
    at, names = 8, b''
    while at + 60 <= len(data):
        name, size = data[at:at + 16].rstrip(), int(data[at + 48:at + 58])
        body = data[at + 60:at + 60 + size]
        at += 60 + size + (size & 1)
        if name == b'//':
            names = body
            continue
        if name[:1] == b'/' and name[1:].isdigit():
            begin = int(name[1:])
            name = names[begin:names.index(b'/\n', begin)]
        elif name.startswith(b'#1/'):
            n = int(name[3:])
            name, body = body[:n].rstrip(b'\0'), body[n:]
        yield f'{path.name}({name.decode().rstrip("/")})', body


def load(paths):
    """Yield every x86-64 relocatable object in files, archives and directories."""
    for path in paths:
        for file in ([path] if path.is_file() else sorted(p for p in path.rglob('*') if p.is_file())):
            if file.suffix not in ('.o', '.rlib', '.a') or 'no-opt' in file.name:
                continue
            for name, data in archive(file):
                if data[:6] == b'\x7fELF\x02\x01' and data[16:20] == b'\x01\x00\x3e\x00':
                    yield Object(name, data)
