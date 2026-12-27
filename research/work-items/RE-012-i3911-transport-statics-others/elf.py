"""Small ELF readers for verify.py: node #115 (linked, read as data) and post-LTO object files."""
import hashlib
import mmap
import struct

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def sections(data):
    off, = struct.unpack_from('<Q', data, 40)
    size, count, names = struct.unpack_from('<HHH', data, 58)
    rows = [struct.unpack_from('<IIQQQQIIQQ', data, off + i * size) for i in range(count)]
    base = rows[names][4]
    return [(cstr(data, base + r[0]), *r[1:]) for r in rows]


def cstr(data, at):
    return bytes(data[at:data.find(b'\0', at)]).decode()


class Node:
    def __init__(self, path):
        self.file = open(path, 'rb')
        self.data = mmap.mmap(self.file.fileno(), 0, access=mmap.ACCESS_READ)
        assert hashlib.sha256(self.data).hexdigest() == SHA, 'node #115 digest'
        off, = struct.unpack_from('<Q', self.data, 32)
        count, = struct.unpack_from('<H', self.data, 56)
        self.load = [p for p in (struct.unpack_from('<IIQQQQQQ', self.data, off + 56 * i) for i in range(count)) if p[0] == 1]
        self.rela, self.names = {}, {}
        secs = sections(self.data)
        for s in secs:
            if s[1] == 4:
                table = secs[s[6]]
                for where, info, addend in struct.iter_unpack('<QQq', self.data[s[4]:s[4] + s[5]]):
                    self.rela[where] = (info & 0xffffffff, addend)
                    if info >> 32:
                        name, = struct.unpack_from('<I', self.data, table[4] + 24 * (info >> 32))
                        self.names[where] = cstr(self.data, secs[table[6]][4] + name)

    def read(self, va, size):
        for _, _, off, start, _, inside, total, _ in self.load:
            if start <= va < start + total:
                have = self.data[off + va - start:off + min(va - start + size, inside)] if va - start < inside else b''
                return have + bytes(size - len(have))
        raise AssertionError(f'{va:#x} is not loaded')

    def pointer(self, slot):
        """Where the RELATIVE relocation at `slot` leads."""
        kind, addend = self.rela.get(slot, (0, 0))
        return addend if kind == 8 else None


class Object:
    def __init__(self, path):
        self.data = data = path.read_bytes()
        self.name = path.name
        self.sections = sections(data)
        tab = next(s for s in self.sections if s[1] == 2)
        strings = self.sections[tab[6]][4]
        self.symbols = []
        for name, info, _, sec, value, size in struct.iter_unpack('<IBBHQQ', data[tab[4]:tab[4] + tab[5]]):
            label = cstr(data, strings + name)
            if not label and info & 15 == 3 and sec < len(self.sections):
                label = self.sections[sec][0]
            self.symbols.append((label, info & 15, sec, value, size))
        self.fields = {}
        for s in self.sections:
            if s[1] == 4:
                self.fields[s[7]] = sorted((o, i & 0xffffffff, i >> 32, a) for o, i, a in struct.iter_unpack('<QQq', data[s[4]:s[4] + s[5]]))

    def content(self, sec, start, size):
        s = self.sections[sec]
        return bytes(size) if s[1] == 8 else data_slice(self.data, s, start, size)

    def refs(self, sec, start, size):
        return [(o - start, k, self.symbols[i], a) for o, k, i, a in self.fields.get(sec, []) if start <= o < start + size]


def data_slice(data, s, start, size):
    return bytes(data[s[4] + start:s[4] + start + size])
