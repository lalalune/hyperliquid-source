"""Static equivalence of node #115 .text FDEs modulo relocated operands.

Two FDEs are copies when they have the same size, equal bytes outside rel32 and
RIP-relative disp32 fields, and every field reaches an equivalent referent:
the same address, a callee that is itself a copy (recursively, to DEPTH levels),
or a data object with equal contents whose relocated words are equivalent.
Only reads the captured ELF; nothing is executed.
"""
from bisect import bisect_right
from functools import lru_cache
import hashlib
import re
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

NODE = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
DEPTH = 6     # #11355 asks for two levels; six leaves the result unchanged from three on
MAX_OBJECT = 4096


class Image:
    def __init__(self):
        self.raw = NODE.read_bytes()
        if not (hashlib.sha256(self.raw).hexdigest() == SHA):
            raise AssertionError()
        self.sec = [s for s in sections(self.raw) if s['address']]
        self.frames = {f['start']: f['end'] for f in fde_extents(self.raw)[1] if f['section'] == '.text'}
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True
        dyn = next(s for s in self.sec if s['name'] == '.rela.dyn')
        self.rel = {}
        for slot, info, add in struct.iter_unpack('<QQq', self.read(dyn['address'], dyn['size'])):
            self.rel[slot] = add if info & 0xffffffff == 8 else ('sym', info >> 32, add)
        # Object boundaries: every address a relocated word or a RIP-relative LEA pattern in .text names.
        marks = {v for v in self.rel.values() if isinstance(v, int)}
        text = next(s for s in self.sec if s['name'] == '.text')
        code, base = self.read(text['address'], text['size']), text['address']
        for m in re.finditer(rb'(?=[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d](....))', code, re.S):
            marks.add(base + m.start() + 7 + struct.unpack('<i', m[1])[0])
        marks.update(s['address'] for s in self.sec)
        marks.update(s['address'] + s['size'] for s in self.sec)
        self.marks = sorted(marks)

    def section(self, va):
        for s in self.sec:
            if s['address'] <= va < s['address'] + s['size']:
                return s
        return None

    def read(self, va, n):
        s = self.section(va)
        if s is None or s['type'] == 8:
            return None
        o = s['offset'] + va - s['address']
        return self.raw[o:o + n]

    @lru_cache(None)
    def refs(self, s):
        """(bytes with operand fields zeroed, [(field offset, 'c'|'d', destination, operand size)], fully decoded?)."""
        if s not in self.frames:
            return None
        n = self.frames[s] - s
        body = bytearray(self.read(s, n))
        rows, at = [], 0
        for i in self.md.disasm(bytes(body), s):
            at = i.address - s + i.size
            if i.opcode[0] in (0xe8, 0xe9) and i.size >= 5:
                dst = i.address + i.size + struct.unpack_from('<i', body, at - 4)[0]
                if not s <= dst < s + n:
                    rows.append((at - 4, 'c', dst, 0))
            elif i.opcode[0] == 0x0f and 0x80 <= i.opcode[1] <= 0x8f and i.size >= 6:
                dst = i.address + i.size + struct.unpack_from('<i', body, at - 4)[0]
                if not s <= dst < s + n:
                    rows.append((at - 4, 'c', dst, 0))
            elif i.modrm_offset and i.modrm & 0xc7 == 5:
                # A load or store names its object's size; an LEA (size 0) does not.
                size = 0 if i.mnemonic == 'lea' else max(p.size for p in i.operands if p.type == capstone.x86.X86_OP_MEM)
                rows.append((i.address - s + i.disp_offset, 'd', i.address + i.size + i.disp, size))
        for o, _, _, _ in rows:
            body[o:o + 4] = bytes(4)
        return bytes(body), rows, at == n

    def extent(self, va):
        i = bisect_right(self.marks, va)
        return self.marks[i] - va


class Compare:
    """same(a, b) returns None for a copy, else the first difference as (kind, offset, text)."""

    def __init__(self, image):
        self.im = image

    def code(self, a, b, depth):
        if a == b:
            return None
        ra, rb = self.im.refs(a), self.im.refs(b)
        if not ra or not rb:
            return f'{a:#x} or {b:#x} is not an FDE start'
        if ra[0] != rb[0]:
            return f'{a:#x} ({len(ra[0])} B) and {b:#x} ({len(rb[0])} B) differ'
        if depth == 0:
            return None
        r = self.same(a, b, depth - 1)
        return None if r is None else f'{a:#x}/{b:#x} nested: {r[2]}'

    def word(self, x, y, depth):
        """Relocated words (GOT slots, vtable entries, pointers)."""
        p, q = self.im.rel.get(x), self.im.rel.get(y)
        if p == q:
            return None
        if not isinstance(p, int) or not isinstance(q, int):
            return f'relocated word {x:#x} and {y:#x} differ in kind'
        return self.target(p, q, depth)

    def target(self, p, q, depth):
        if p == q:
            return None
        sp, sq = self.im.section(p), self.im.section(q)
        if sp is None or sq is None or sp['name'] != sq['name']:
            return f'{p:#x} and {q:#x} are in different sections'
        if sp['flags'] & 4:
            return self.code(p, q, depth)
        return self.data(p, q, depth)

    def data(self, x, y, depth, owner=None, size=0):
        im = self.im
        sx = im.section(x)
        if sx['name'] in ('.bss', '.data', '.tbss', '.tdata'):
            return f"{sx['name']} {x:#x} and {y:#x} are distinct writable objects"
        n = size or min(im.extent(x), im.extent(y), MAX_OBJECT)
        bx, by = im.read(x, n), im.read(y, n)
        if owner and not size and x % 4 == 0 and y % 4 == 0:
            a, b = owner
            na, nb = im.frames[a] - a, im.frames[b] - b
            k = 0
            while k + 4 <= n:
                tx, ty = x + struct.unpack_from('<i', bx, k)[0] - a, y + struct.unpack_from('<i', by, k)[0] - b
                if not (0 <= tx < na and 0 <= ty < nb):
                    break
                if tx != ty:
                    return f'jump tables {x:#x} and {y:#x} differ at +{k:#x}'
                k += 4
            if k >= 8:
                return None
        k = 0
        while k < n:
            if x + k in im.rel or y + k in im.rel:
                if (x + k in im.rel) != (y + k in im.rel):
                    return f'data {x:#x} and {y:#x}: relocation at +{k:#x} on one side only'
                if depth > 0:
                    r = self.word(x + k, y + k, depth - 1)
                    if r:
                        return f'data {x:#x}/{y:#x} +{k:#x}: {r}'
                k += 8
                continue
            if bx[k] != by[k]:
                return f'data {x:#x} and {y:#x} ({n} B) differ at +{k:#x}'
            k += 1
        return None

    def field(self, a, b, kind, x, y, size, depth=DEPTH):
        """None when the operands of copies a and b that name x and y are equivalent, else the reason."""
        im = self.im
        if x == y or (a <= x < im.frames[a] and x - a == y - b):
            return None
        sx, sy = im.section(x), im.section(y)
        if sx is None or sy is None or sx['name'] != sy['name']:
            return f'{x:#x} and {y:#x} are in different sections'
        if kind == 'c' or sx['flags'] & 4:
            return self.code(x, y, depth)
        if sx['name'] == '.got':
            return self.word(x, y, depth)
        return self.data(x, y, depth, (a, b), size)

    @lru_cache(None)
    def same(self, a, b, depth=DEPTH):
        ra, rb = self.im.refs(a), self.im.refs(b)
        if ra[0] != rb[0] or [r[:2] for r in ra[1]] != [r[:2] for r in rb[1]]:
            return 'body', 0, 'bytes differ outside operand fields'
        if not ra[2] or not rb[2]:
            return 'decode', 0, 'the body does not decode to its end'
        for (o, k, x, size), (_, _, y, _) in zip(ra[1], rb[1]):
            r = self.field(a, b, k, x, y, size, depth)
            if r:
                return ('callee' if k == 'c' else 'data'), o, f'+{o:#x}: {r}'
        return None
