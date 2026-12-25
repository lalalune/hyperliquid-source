"""Blind the four roots before deriving displacements from objects and disjoint #115 witnesses."""
from collections import defaultdict
from copy import copy
import struct

from review import ROOTS, canonical, digest, refs, require


def one(items, what):
    items = list(items)
    require(len(items) == 1, f'{what}: {len(items)} candidates')
    return items[0]


def section(image, name):
    s = image.secs[name]
    return s['address'], image.data[s['offset']:s['offset'] + s['size']]


def blinded(image, fill):
    """Inputs are the specified root starts, boundaries and other #115 bytes. Remove all four bodies together."""
    data = bytearray(image.data)
    spans = [(a, image.fdes[a]['end']) for a in ROOTS]
    for a, b in spans:
        off = image._offset('.text', a)
        data[off:off + b - a] = bytes([fill]) * (b - a)
    other = copy(image)
    other.data, other._frames = bytes(data), {}
    other.fdes = {a: f for a, f in image.fdes.items()
                  if all(a >= hi or f['end'] <= lo for lo, hi in spans)}
    return other


class Layout:
    def __init__(self, image):
        self.image = image
        self.node = refs.placer.Node(image, [])
        self.ro, self.text = section(image, '.rodata')
        self.sizes, self.cache, self.trace = defaultdict(list), {}, {}
        for a, f in image.fdes.items():
            self.sizes[f['end'] - a].append(a)
        self.cell = self.edge(0x1560a40, 0x20, '488d05')
        require(self.edge(0x1560a40, 2, '8b05') == self.edge(0x1560a40, 0x36, '488d3d') == self.cell + 24
                and self.node.pointer[self.cell] == 0x1568de0, 'argument summary initializer and state')
        self.table = self.edge(0x1560a40, 0x3d, '488d0d')
        self.location = self.edge(0x1560a40, 0x44, '4c8d05')
        require(self.node.pointer[self.table + 32] == 0x155fd80 and all(
            image.fdes[self.node.pointer[self.table + off]]['end'] - self.node.pointer[self.table + off] == 78
            for off in (24, 32)), 'Once methods')
        self.command = self.edge(0x1536720, 0xc2, 'e8')
        require(self.command == self.edge(0x1536720, 0xff, 'e8') == self.edge(0x1536720, 0x2aa, 'e8')
                != self.edge(0x1565460, 0x681, 'e8'), 'separate process groups')

    def edge(self, a, at, op):
        """Read a disjoint FDE at a known operand, with an opcode guard."""
        prefix = bytes.fromhex(op)
        require(a in self.image.fdes and len(prefix) <= at <= self.image.fdes[a]['end'] - a - 4,
                f'{a:#x}+{at:#x}: disjoint operand')
        p = a + at
        code = self.image.body(p - len(prefix), len(prefix) + 4)
        require(code[:-4] == prefix, f'{p:#x}: opcode {op}')
        dest = p + 4 + struct.unpack('<i', code[-4:])[0]
        self.trace[hex(p)] = (hex(a), code.hex(), hex(dest))
        return dest

    def unique(self, data):
        pos = self.text.find(data)
        require(pos >= 0 and self.text.find(data, pos + 1) < 0, 'nonunique literal ' + data.hex())
        return self.ro + pos

    def datum(self, compiled):
        if 'location' in compiled:
            name, line, col = compiled['location']
            base, data = section(self.image, '.data.rel.ro')
            i = self.location - base
            require(data[i + 8:i + 24] == struct.pack('<QII', len(name), line, col)
                    and self.node.pointer[self.location] == self.unique(name.encode()), 'Once source')
            return self.location, 'build mode Once location'
        if 'cell' in compiled:
            require('9ARGUMENTS' in compiled['cell'], 'unknown cell')
            return self.cell, 'build mode cell'
        data = bytes.fromhex(compiled['data'])
        if compiled['pointers']:
            base, relro = section(self.image, '.data.rel.ro')
            i = self.table - base
            require(compiled['pointers'] == [24, 32] and relro[i:i + 40] == data, 'Once table')
            return self.table, 'build mode table'
        if data in (b'-R', b'-al', b'cp'):
            group = b'-R-alcpmvtmp'
            pos = self.unique(group)
            require(pos + group.index(b'mv') == self.edge(0x1502da0, 0x6a, '488d05'), 'move string group')
            return pos + group.index(data), 'adjacent file commands'
        if data == b'\xc0\0':
            return self.edge(0x1502da0, 0x193, '488d35'), 'move display'
        if data == b'-c':
            return self.edge(0x1536720, 0x4a, '488d35'), 'output command'
        if data == b'2>&1':
            embedded = [b'\xc0\x03 > \xc0\x05 2>&1\0', b'\x01(\xc0\x12) > /dev/null 2>&1\0',
                        b'\x01(\xc0\x04) > \xc0\x0c 2>&1 && rm \xc8\x01\0\0']
            skip = {self.unique(m) + m.index(data) for m in embedded}
            found, i = [], self.text.find(data)
            while i != -1:
                found.append(self.ro + i)
                i = self.text.find(data, i + 1)
            return one(set(found) - skip, 'standalone redirection'), 'unembedded redirect'
        return self.unique(data), 'unique literal'

    def candidates(self, c):
        key = c['size'], c['sha256'], tuple(c['fields'])
        if key not in self.cache:
            size, sha, offsets = key
            mask = [(at, 4) for at in offsets]
            self.cache[key] = [a for a in self.sizes[size] if
                               digest(refs.raw_equal.closure.masked(self.image.body(a, size), mask)) == sha]
        return self.cache[key]

    def code(self, root, c, formats):
        name = c['function']
        for address, suffix in ROOTS.items():
            if name.endswith(suffix):
                return address, 'root symbol'
        options = self.candidates(c)
        if len(options) == 1:
            return options[0], 'unique FDE'
        if name in formats:
            fmt = self.unique(bytes.fromhex(formats[name]))
            selected = one((x for x in options if self.edge(x, 0x34, '488d3d') == fmt), name)
            if '10wait_inner' in name:
                self.io = getattr(self, 'io', selected)
                require(self.edge(self.io, 0x12, '488d05') == self.edge(selected, 0x12, '488d05')
                        and self.edge(self.io, 0x3e, 'e8') == self.edge(selected, 0x3e, 'e8'), 'shell diagnostic pair')
            return selected, f'diagnostic format / {len(options)} FDEs'
        via_move = [('10QuoteErrorE4from', 0x1bb, 'e8'), ('4core3fmtReNtB6_7Display3fmt', 0x155, '488d05'),
                    ('14LimitedDisplay', 0x187, '488d05'), ('5Error3msg', 0x1b1, 'e8')]
        if '4core3fmt7Display3fmt' in name:
            x = (self.edge(0x1536720, 0x122, '488d05') if root == 0x1535fd0 else
                 self.edge(0x15026e0, 0x12, '488d05'))
            label = 'output or writer diagnostic'
        elif '6StringNtB6_7Display3fmt' in name or '10format_err' in name:
            x = self.edge(self.io, 0x3e, 'e8') if '10format_err' in name else self.edge(self.io, 0x12, '488d05')
            label = 'diagnostic operands'
        elif '7process7CommandE' in name:
            x, label = self.command, 'output Command cleanup'
        elif '7process5ChildE' in name:
            alt = self.edge(0x1565460, 0x957, 'e8')
            x = one(set(options) - {alt}, 'Child neighbor')
            require(0 < self.command - x < 0x200 and 0 < self.edge(0x1565460, 0x681, 'e8') - alt < 0x200,
                    'separate Child cleanup pairs')
            label = 'paired Child cleanup'
        elif '18handle_alloc_error' in name:
            x = one((a for a in options if self.node.pointer[self.edge(a, 0xf, 'ff15')] in options),
                    'outer allocator failure wrapper')
            label = 'outer allocator failure wrapper'
        else:
            part, at, op = one((v for v in via_move if v[0] in name), name)
            x, label = self.edge(0x1502da0, at, op), 'move ' + part
        require(x in options, f'{x:#x} outside {name} candidate set')
        return x, f'{label} / {len(options)} FDEs'

    def resolve(self, root, field, formats):
        c, kind = field['compiled'], field['kind']
        if 'undefined' in c:
            name = c['undefined']
            if name in ('close', '_Unwind_Resume'):
                return (one(self.node.imports[name], name) if kind == 9 else self.node.plt[name]), 'import'
            address, why = refs.placer.JEMALLOC[name.removeprefix('_rjem_')], 'jemalloc'
        elif 'function' in c:
            address, why = self.code(root, c, formats)
        else:
            address, why = self.datum(c)
        if kind == 9:
            return one(self.node.slots[address], f'GOT for {address:#x}'), why + ' GOT'
        require(kind in (2, 4), 'direct field')
        return address, why

    def place(self, rows, compiler):
        bodies, log = {}, []
        for r in rows:
            k, a = r['start'], int(r['start'], 16)
            entry = compiler[k]
            require(digest(canonical(r)) == entry['inputs_sha256'], 'link inputs')
            body = bytearray.fromhex(entry['body'])
            mask = [(f['offset'], 4) for f in r['fields']]
            require(len(body) == r['bytes'] and digest(refs.raw_equal.closure.masked(body, mask)) == r['sha256'],
                    'unplaced body')
            # Pick the two literal-backed diagnostics before resolving the formatters they share.
            for f in r['fields']:
                if f['compiled'].get('function') in entry['diagnostics']:
                    self.code(a, f['compiled'], entry['diagnostics'])
            for f in r['fields']:
                off = f['offset']
                dest, why = self.resolve(a, f, entry['diagnostics'])
                require(body[off:off + 4] == bytes(4), 'nonzero object operand')
                word = dest + f['delta'] - (a + off + 4)
                struct.pack_into('<i', body, off, word)
                log.append((k, hex(off), hex(dest), body[off:off + 4].hex(), why))
            bodies[k] = bytes(body)
        return bodies, log
