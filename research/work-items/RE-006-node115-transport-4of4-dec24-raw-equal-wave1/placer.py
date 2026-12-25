"""Relocation placement for node #115 windows from compiled objects, without reading the measured windows.

The node image used for every lookup has all bytes of the measured windows set to 0xCC. A field is placed by what its
symbol is:
  content   the one #115 address whose code (outside compiled relocation fields) or data (pointers followed) is that
            of the symbol; imports by their dynamic symbol; jemalloc entry points by the registry (JEMALLOC)
  witness   the address another compiled function of the same build gives for the symbol, read in the one unmeasured
            #115 function that has its code
  near      several equal copies, direct call: the copy nearest to the window
  near-ref  several equal copies, any other field: the copy whose nearest reference from unmeasured code is nearest
The two near rules are heuristics (one copy per codegen unit); only the final comparison shows that a choice is right.
"""
import bisect
from collections import defaultdict
from pathlib import Path
import re
import struct
import subprocess
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as uc  # noqa: E402

JEMALLOC = {'malloc': 0x6355830, 'calloc': 0x6355900, 'mallocx': 0x63577f0, 'rallocx': 0x635a790,
            'realloc': 0x635a7a0, 'sdallocx': 0x635de30}
ABS64, PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX = 1, 2, 4, 9, 41, 42
FUNC, SECTION = 2, 3
KINDS = (PC32, PLT32, GOTPCREL, GOTPCRELX, REX_GOTPCRELX)


class Node:
    """Node #115 with the measured windows blinded."""

    def __init__(self, target, measured):
        self.target, self.text = target, target.secs['.text']
        self.measured = sorted(measured)
        self.starts = [a for a, _ in self.measured]
        blind = bytearray(target.data)
        for start, end in self.measured:
            at = self.text['offset'] + start - self.text['address']
            blind[at:at + end - start] = b'\xcc' * (end - start)
        self.data = bytes(blind)
        self.seen = {}  # address -> places that refer to it
        self.slots, self.imports, self.pointer, self.plt = defaultdict(list), defaultdict(list), {}, {}
        names = [n for n, _, _ in target._symtab('.dynsym', '.dynstr')]
        got = target.secs['.got']
        for at, info, add in self._rela('.rela.dyn'):
            inside = got['address'] <= at < got['address'] + got['size']
            if info & 0xffffffff == uc.R_RELATIVE:
                self.pointer[at] = add
                if inside:
                    self.slots[add].append(at)
            elif inside and info & 0xffffffff in (1, 6):
                self.imports[names[info >> 32]].append(at)
        for i, (_, info, _) in enumerate(self._rela('.rela.plt')):
            self.plt[names[info >> 32]] = target.secs['.plt']['address'] + 16 * (i + 1)
        self.by_head = {n: defaultdict(list) for n in (0, 2, 4, 8)}  # (size, first n bytes) -> functions
        for fde in target.fdes.values():
            at, size = self.text['offset'] + fde['start'] - self.text['address'], fde['end'] - fde['start']
            for n, table in self.by_head.items():
                table[size, target.data[at:at + n]].append(fde['start'])

    def _rela(self, name):
        s = self.target.secs[name]
        return struct.iter_unpack('<QQq', self.data[s['offset']:s['offset'] + s['size']])

    def is_measured(self, va):
        i = bisect.bisect_right(self.starts, va) - 1
        return i >= 0 and va < self.measured[i][1]

    def displacement(self, va):
        at = self.text['offset'] + va - self.text['address']
        return struct.unpack_from('<i', self.data, at)[0]

    def functions_like(self, obj, sec, offset, size):
        """#115 functions with the compiled code; only bytes outside its relocation fields are compared."""
        body, fields = obj.body(sec, offset, size)
        head = max(n for n in self.by_head if n <= (fields[0][0] if fields else size))
        found = []
        for va in self.by_head[head].get((size, bytes(body[:head])), ()):
            at = self.text['offset'] + va - self.text['address']
            code = self.target.data[at:at + size]
            if uc.same_code(body, fields, code) and obj.relaxed(sec, offset, body, code):
                found.append(va)
        return found

    def references(self, addresses):
        """Rip-relative references to the addresses from code outside the measured windows."""
        new = {a for a in addresses if a not in self.seen}
        if new:
            low, high = min(new), max(new)
            wanted = np.zeros(high - low + 3, bool)  # both ends stay False for everything out of range
            wanted[[a - low + 1 for a in new]] = True
            self.seen.update({a: [] for a in new})
            for shift in range(4):
                n = (self.text['size'] - shift) // 4
                first = self.text['address'] + shift
                to = np.frombuffer(self.data, '<i4', n, self.text['offset'] + shift).astype(np.int64)
                to += np.arange(first + 4 - low + 1, first + 4 - low + 1 + 4 * n, 4, dtype=np.int64)
                np.clip(to, 0, high - low + 2, out=to)
                for j in np.nonzero(wanted[to])[0]:
                    if not self.is_measured(first + 4 * int(j)):
                        self.seen[int(to[j]) + low - 1].append(first + 4 * int(j))
        return {a: self.seen[a] for a in addresses}


class Build:
    """Objects of one linked program; undefined names fall back to the compiler's library objects."""

    def __init__(self, blobs, library=None):
        self.objects, self.names, self.library = [uc.Object(b) for b in blobs], {}, library
        for obj in self.objects:
            for name, kind, sec, value, size in obj.syms:
                if 0 < sec < len(obj.sh) and kind <= FUNC and name:
                    self.names.setdefault(obj.text(name), (obj, sec, value, size, kind))

    def find(self, name):
        return self.names.get(name) or (self.library.find(name) if self.library else None)


def library():
    root = subprocess.run(['rustc', '+1.95.0', '--print', 'sysroot'], capture_output=True, text=True, check=True)
    folder, blobs = Path(root.stdout.strip()) / 'lib/rustlib/x86_64-unknown-linux-gnu/lib', []
    for path in sorted(folder.glob('lib*.rlib')):
        if re.match(r'lib(core|alloc|std|hashbrown|panic_unwind|unwind)-', path.name):
            data, pos = path.read_bytes(), 8
            while pos < len(data):
                size = int(data[pos + 48:pos + 58])
                if data[pos + 60:pos + 64] == b'\x7fELF':
                    blobs.append(data[pos + 60:pos + 60 + size])
                pos += 60 + size + size % 2
    return Build(blobs)


class Placer:
    def __init__(self, node, build):
        self.node, self.build, self.cache, self.active = node, build, {}, set()
        self.witness = defaultdict(set)
        for obj in build.objects:
            for _, sec, offset, size in obj.functions():
                fields = obj.body(sec, offset, size)[1]
                if size < 24 or size - sum(w for _, w in fields) < 16:
                    continue
                like = self.node.functions_like(obj, sec, offset, size)
                if len(like) != 1 or node.is_measured(like[0]):
                    continue
                for at, (kind, index, add) in obj.relocations(sec).items():
                    if offset <= at < offset + size and kind in KINDS:
                        place = like[0] + at - offset
                        self.witness[self.key(obj, index), kind == GOTPCREL].add(
                            place + node.displacement(place) - add)

    @staticmethod
    def key(obj, index):
        name, _, sec, value, _ = obj.syms[index]
        if name:
            return re.sub(r'\.llvm\.\d+$', '', obj.text(name))
        section = obj.section_name(sec) if 0 < sec < len(obj.sh) else ''
        if section.startswith(('.rodata..L', '.data.rel.ro..L', '.text.')):
            return f'{section}+{value}'
        return id(obj), sec, value

    def symbol(self, obj, index):
        name, kind, sec, value, size = obj.syms[index]
        text = obj.text(name) if name else ''
        return (text, *(self.build.find(text) or (None,) * 5)) if sec == 0 else (text, obj, sec, value, size, kind)

    def addresses(self, symbol):
        name, obj, sec, value, size, kind = symbol
        if obj is None:
            return [JEMALLOC[name[6:]]] if name.startswith('_rjem_') and name[6:] in JEMALLOC else []
        key = id(obj), sec, value, kind
        if key in self.active:
            return []
        if key not in self.cache or kind != FUNC and size == 0:  # a jump table depends on the window
            self.active.add(key)
            self.cache[key] = self.node.functions_like(obj, sec, value, size) if kind == FUNC else \
                self.data(obj, sec, value, size)
            self.active.discard(key)
        return self.cache[key]

    def data(self, obj, sec, value, size):
        """Addresses with this content: bytes in .rodata, or words in .data.rel.ro whose pointers name equal content."""
        raw = obj.section(sec)[value:value + size if size else None]
        rels = {at - value: r for at, r in obj.relocations(sec).items() if value <= at < value + len(raw)}
        if raw and len(rels) * 4 == len(raw) and all(kind == PC32 for kind, _, _ in rels.values()):
            return self.table(obj, rels)
        if not raw or any(kind != ABS64 for kind, _, _ in rels.values()):
            return []
        image = self.node.target.secs['.data.rel.ro' if rels else '.rodata']
        if not rels:
            blob, align = self.node.data[image['offset']:image['offset'] + image['size']], max(1, obj.sh[sec][8])
            found, at = [], blob.find(raw)
            while at >= 0 and len(found) < 200:
                if (image['address'] + at) % align == 0:
                    found.append(image['address'] + at)
                at = blob.find(raw, at + 1)
            return found
        words = np.frombuffer(self.node.data, '<u8', image['size'] // 8, image['offset'])
        ok = np.ones(len(words) - len(raw) // 8 + 1, bool)
        for i in range(0, len(raw) - 7, 8):
            if i not in rels:
                ok &= words[i // 8:i // 8 + len(ok)] == struct.unpack_from('<Q', raw, i)[0]
        want = {i: {a + add for a in self.addresses(self.symbol(obj, index))} for i, (_, index, add) in rels.items()}
        return [va for va in (image['address'] + 8 * int(j) for j in np.nonzero(ok)[0])
                if all(self.node.pointer.get(va + i) in w for i, w in want.items())]

    def table(self, obj, rels):
        """Jump tables whose entries lead to the compiled arms of the function being placed."""
        home, sec, offset, start = self.home
        if any(home is not obj or obj.syms[index][2] != sec for _, index, _ in rels.values()):
            return []
        s = self.node.target.secs['.rodata']
        entries = np.frombuffer(self.node.data, '<i4', s['size'] // 4, s['offset']).astype(np.int64)
        to = s['address'] + 4 * np.arange(len(entries), dtype=np.int64) + entries  # arm + 4 * position in the table
        ok = np.ones(len(entries) - len(rels) + 1, bool)
        for i, (_, index, add) in rels.items():
            ok &= to[i // 4:i // 4 + len(ok)] == start - offset + obj.syms[index][3] + add
        return [s['address'] + 4 * int(j) for j in np.nonzero(ok)[0]]

    def values(self, obj, kind, index, add):
        """Every possible S + A (or slot + A) of a field."""
        symbol = self.symbol(obj, index)
        name, owner, sec, value, _, what = symbol
        if kind in (PC32, PLT32):
            if owner is None and name in self.node.plt:
                return {self.node.plt[name] + add}
            if what == SECTION or owner is not None and owner.section_name(sec).startswith('.rodata.cst'):
                pool = re.search(r'\.cst(\d+)', owner.section_name(sec))
                if pool:  # a merged constant: the piece that holds the operand
                    width, at = int(pool[1]), value + add + 4
                    return {a + at % width - 4 for a in self.data(owner, sec, at - at % width, width)}
                if owner.sh[sec][2] & 4:
                    return {a - 4 for names, s, o, size in owner.functions() if (s, o) == (sec, value + add + 4)
                            for a in self.addresses((names[0], owner, s, o, size, FUNC))}
                return {a + add for a in self.data(owner, sec, 0, 0)}
            return {a + add for a in self.addresses(symbol)}
        if owner is None and name in self.node.imports:
            return {slot + add for slot in self.node.imports[name]}
        if kind == GOTPCREL:
            return {slot + add for a in self.addresses(symbol) for slot in self.node.slots.get(a, ())}
        return {a + add for a in self.addresses(symbol)}  # GOTPCRELX to a local symbol is relaxed by the linker

    def place(self, obj, sec, offset, size, start):
        """[[field offset, kind, symbol, rule, S + A, equal copies]] of a function at start; no rule if unresolved."""
        rows, unsettled, self.home = [], {}, (obj, sec, offset, start)
        for at, (kind, index, add) in sorted(obj.relocations(sec).items()):
            if not offset <= at < offset + size:
                continue
            values = self.values(obj, kind, index, add) if kind in KINDS else set()
            seen = {w + add for w in self.witness[self.key(obj, index), kind == GOTPCREL]}
            rule, both = 'content', (values & seen if values else seen)
            copies = sorted(values) if len(values) > 1 else []
            if len(values) != 1:
                if kind != PLT32 and len(both) == 1 or not values and len(both) == 1:
                    rule, values = 'witness', both
                elif values and kind == PLT32:
                    rule, values = 'near', {min(values, key=lambda v: (abs(v - start), v))}
                elif values or both:
                    rule, unsettled[len(rows)] = 'near-ref', (values or both, add)
                else:
                    rule = ''
            symbol = self.symbol(obj, index)
            rows.append([at - offset, kind, symbol[0] or symbol[1].section_name(symbol[2]), rule,
                         next(iter(values)) if len(values) == 1 else None, copies])
        if unsettled:
            refs = self.node.references({v - add for values, add in unsettled.values() for v in values})
            for i, (values, add) in unsettled.items():
                near = [(abs(place - start), v) for v in values for place in refs.get(v - add, ())]
                rows[i][3:] = ['near-ref', min(near)[1], sorted(values)] if near else ['', None, []]
        return rows


def fill(body, rows, start):
    """The compiled body with its fields set to the placed values."""
    out = bytearray(body)
    for at, _, _, _, value in rows:
        out[at:at + 4] = struct.pack('<i', value - start - at)
    return bytes(out)
