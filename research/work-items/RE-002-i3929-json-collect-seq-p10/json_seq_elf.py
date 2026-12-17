"""Target image and compiled objects of the collect_seq packet."""
import collections
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from byte_progress import digest, require  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PC32 = 2


class Image:
    def __init__(self, data):
        require(digest(data) == SHA, 'wrong target')
        self.table = sections(data)
        self.data = data
        self.sections = [s for s in self.table if s['address'] and s['type'] != 8]
        self.ends = {r['start']: r['end'] for r in eh_frame_records(data)[1]}
        named = {s['name']: s for s in self.table}
        sym, names = named['.dynsym'], named['.dynstr']
        self.slots = {}
        for s in self.table:
            if s['type'] != 4:
                continue
            for at, info, addend in struct.iter_unpack('<QQq', data[s['offset']:s['offset'] + s['size']]):
                if info & 0xffffffff == 8:
                    self.slots[at] = addend
                elif info & 0xffffffff in (6, 1):
                    name = names['offset'] + struct.unpack_from('<I', data, sym['offset'] + 24 * (info >> 32))[0]
                    self.slots[at] = data[name:data.index(b'\0', name)].decode()

    def at(self, address, size):
        for s in self.sections:
            if s['address'] <= address and address + size <= s['address'] + s['size']:
                start = s['offset'] + address - s['address']
                return self.data[start:start + size]
        return b''

    def body(self, start):
        return self.at(start, self.ends[start] - start)

    def operand(self, start, field):
        return start + field['offset'] - field['addend'] + struct.unpack('<i', self.at(start + field['offset'], 4))[0]

    def location(self, address):
        """[file, line, column] of a core::panic::Location in relocated read-only data."""
        size, line, column = struct.unpack_from('<QII', self.at(address, 24), 8)
        text = self.slots.get(address)
        require(isinstance(text, int) and size < 400, 'not a Location')
        return [self.at(text, size).decode(), line, column]


class Objects:
    """Functions and data of the saved codegen-unit objects of one build."""

    def __init__(self, directory):
        self.functions, self.data = {}, {}
        for path in sorted(directory.glob('*.o')):
            raw = path.read_bytes()
            if raw[:4] == b'\x7fELF':
                self.read(raw)

    def read(self, raw):
        table = sections(raw)
        part = [b'' if s['type'] == 8 else raw[s['offset']:s['offset'] + s['size']] for s in table]
        by_name = {s['name']: i for i, s in enumerate(table)}
        if '.symtab' not in by_name:
            return
        strings = part[by_name['.strtab']]
        symbols = [(strings[n:strings.index(b'\0', n)].decode(), info & 15, shndx, value, size)
                   for n, info, _, shndx, value, size in struct.iter_unpack('<IBBHQQ', part[by_name['.symtab']])]
        relocations = collections.defaultdict(list)
        for i, s in enumerate(table):
            if s['name'].startswith('.rela'):
                relocations[s['name'][5:]] += struct.iter_unpack('<QQq', part[i])

        def content(index, offset):
            """('location', [file, line, column]), ('bytes', hex) or ('data', section) of a data operand."""
            rows = relocations.get(table[index]['name'], [])
            here = [r for r in rows if r[0] == offset]
            if here and len(part[index]) >= offset + 24:
                size, line, column = struct.unpack_from('<QII', part[index], offset + 8)
                _, _, shndx, value, _ = symbols[here[0][1] >> 32]
                if 0 < shndx < len(table) and size < 400:
                    start = value + here[0][2]
                    text = part[shndx][start:start + size]
                    if text.endswith(b'.rs'):
                        return 'location', [text.decode(), line, column]
            if any(offset <= r[0] for r in rows):
                return 'data', table[index]['name']
            return 'bytes', part[index][offset:].hex()

        for name, kind, shndx, value, size in symbols:
            if not name or not 0 < shndx < len(table) or not size:
                continue
            if kind == 1:
                self.data.setdefault(name, content(shndx, value))
            if kind != 2:
                continue
            fields = []
            for at, info, addend in relocations.get(table[shndx]['name'], []):
                if not value <= at < value + size:
                    continue
                referent, r_kind, r_shndx, r_value, _ = symbols[info >> 32]
                if 0 < r_shndx < len(table) and r_kind != 2:
                    if table[r_shndx]['name'].startswith('.text.'):
                        what = 'symbol', referent or table[r_shndx]['name'][6:]
                    else:
                        what = content(r_shndx, r_value + addend + 4)
                else:
                    what = 'symbol', referent
                fields.append((dict(offset=at - value, width=4, kind=info & 0xffffffff, addend=addend), what))
            fields.sort(key=lambda f: f[0]['offset'])
            self.functions.setdefault(name, (part[shndx][value:value + size], fields))

    def operands(self, name):
        for field, what in self.functions[name][1]:
            yield field, self.data.get(what[1], what) if what[0] == 'symbol' and field['kind'] == PC32 else what


def blank(body, fields):
    body = bytearray(body)
    for field in fields:
        body[field['offset']:field['offset'] + 4] = bytes(4)
    return bytes(body)
