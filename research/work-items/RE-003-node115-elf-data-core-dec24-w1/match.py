"""Bind compiled functions to registered .text windows and read the data they own at the node addresses.

A function is bound by code only: same size, equal bytes outside relocation fields (at least eight), only the
relaxations the psABI allows, and every direct call/jump field (E8/E9) of the node reaching an FDE start, the PLT or
the function itself. Four kinds of data follow a bound function:

  lsda     its exception table, when no type entry holds a link-time field
  jump     a complete .rodata input section of one or more tables of R_X86_64_PC32 cells into the function; the case
           offsets are compiled and are placed at the table address of the node's reference
  literal  one entry of a mergeable .rodata section
  section  a complete .rodata/.data.rel.ro input section; pointer words are R_X86_64_RELATIVE slots whose targets are
           compared recursively (functions by code, data by content)
"""
import bisect
import collections
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402

SHARD = 'research/data-windows/elf-data-core-dec24-w1.json'
INDEX = 'research/data-windows.json'


def load(path):
    return json.loads((ROOT / path).read_bytes())


def text_windows(target):
    """Registered node115 .text windows over one complete FDE: start -> (end, component, dependency)."""
    index = load('research/byte-windows.json')
    rows = list(index.get('windows', []))
    for shard in index['shards']:
        rows += load(shard)['windows']
    out = {}
    for w in rows:
        fde = target.fdes.get(w['start'])
        if w['target'] == 'node115' and fde and fde['end'] == w['end'] and w.get('comparison_mode') != 'extent-mismatch':
            out[w['start']] = (w['end'], w['component'], w.get('dependency'))
    return out


def taken():
    """Merged intervals that the data windows of other shards cover."""
    index = load(INDEX)
    rows = list(index.get('data_windows', []))
    for shard in index['shards']:
        if shard != SHARD:
            rows += load(shard).get('data_windows', [])
    out = []
    for a, b in sorted((w['address'], w['address'] + w['size']) for w in rows if w['target'] == 'node115'):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def blank(body, fields):
    out = bytearray(body)
    for at, width in fields:
        out[at:at + width] = bytes(width)
    return bytes(out)


def place(address, function, tables):
    """Bytes of a section of jump tables: ((start, (case offset, ...)), ...); a cell is relative to its own table."""
    return b''.join(struct.pack(f'<{len(cases)}i', *[function + c - address - start for c in cases])
                    for start, cases in tables)


class Node:
    """The parsed node, its registered code and the data other shards cover."""

    def __init__(self):
        self.image = unwind.load_target()
        self.fdes, self.secs, self.data = self.image.fdes, self.image.secs, self.image.data
        self.windows = text_windows(self.image)
        self.taken = taken()
        self.begins = [a for a, _ in self.taken]
        s = self.secs['.rela.dyn']
        self.slots = {at: (info & 0xffffffff, addend) for at, info, addend in
                      struct.iter_unpack('<QQq', self.data[s['offset']:s['offset'] + s['size']])}

    def free(self, start, end):
        """No byte of the interval is covered by another shard."""
        i = bisect.bisect_right(self.begins, end - 1) - 1
        return i < 0 or self.taken[i][1] <= start

    def read(self, address, size):
        for name in ('.rodata', '.data.rel.ro', '.gcc_except_table'):
            s = self.secs[name]
            if s['address'] <= address and address + size <= s['address'] + s['size']:
                at = s['offset'] + address - s['address']
                return name, self.data[at:at + size]
        return None, None

    def reference(self, function, field):
        """Address that the four-byte pc-relative field ending an operand reaches."""
        return function + field + 4 + struct.unpack_from('<i', self.code(function), field)[0]

    def code(self, function):
        return self.image.body(function, self.fdes[function]['end'] - function)

    def table_starts(self, function, address, size):
        """Offsets in the range that a pc-relative lea of the function reaches."""
        code, out = self.code(function), set()
        for at in range(3, len(code) - 3):
            if code[at - 2] == 0x8d and code[at - 3] in (0x48, 0x4c) and code[at - 1] & 0xc7 == 5:
                to = function + at + 4 + struct.unpack_from('<i', code, at)[0] - address
                if 0 <= to < size:
                    out.add(to)
        return sorted(out)

    def bad_calls(self, function, code, fields):
        """(calls, calls that miss every FDE start, the PLT and the function) over direct E8/E9 fields."""
        plt = self.secs['.plt']
        total = bad = 0
        for at in fields:
            if at and code[at - 1] in (0xe8, 0xe9):
                to = function + at + 4 + struct.unpack_from('<i', code, at)[0]
                total += 1
                bad += not (to in self.fdes or function <= to < function + len(code)
                            or plt['address'] <= to < plt['address'] + plt['size'])
        return total, bad


class Matcher:
    """Data of one build (a list of object files) at the node addresses."""

    def __init__(self, node, blobs):
        self.node, self.objects = node, [unwind.Object(b) for b in blobs]
        self.by_size = collections.defaultdict(list)
        for start, (end, _, _) in node.windows.items():
            self.by_size[end - start].append(start)
        self.masked, self.memo, self.exported, self.sizes = {}, {}, {}, []
        for oi, obj in enumerate(self.objects):
            for i, (name, kind, shndx, _, _) in enumerate(obj.syms):
                if 0 < shndx < len(obj.sh) and name and kind != 3:
                    self.exported.setdefault(obj.text(name), (oi, i))
            self.sizes.append({(s, at): size for _, s, at, size in obj.functions()})
        self.bound, self.calls, self.found, self.assumed = {}, 0, {}, []

    def candidates(self, size, body, fields):
        key = size, fields
        if key not in self.masked:
            groups = collections.defaultdict(list)
            for start in self.by_size[size]:
                groups[hash(blank(self.node.image.body(start, size), fields))].append(start)
            if len(self.masked) > 40000:
                self.masked.clear()
            self.masked[key] = groups
        return self.masked[key].get(hash(blank(body, fields)), ())

    def equal_code(self, obj, section, at, size, start):
        body, fields = obj.body(section, at, size)
        node = self.node.image.body(start, size)
        return blank(body, fields) == blank(node, fields) and obj.relaxed(section, at, body, node)

    def run(self):
        for oi, obj in enumerate(self.objects):
            for names, section, at, size in obj.functions():
                if size not in self.by_size:
                    continue
                body, fields = obj.body(section, at, size)
                if size - sum(w for _, w in fields) < 8:
                    continue
                for start in self.candidates(size, body, fields):
                    if not self.equal_code(obj, section, at, size, start):
                        continue
                    direct = [f - at for f, (kind, _, _) in obj.relocations(section).items()
                              if at <= f < at + size and kind in (2, 4)]
                    calls, bad = self.node.bad_calls(start, self.node.code(start), direct)
                    if bad:
                        continue
                    if start not in self.bound:
                        self.bound[start] = names[0]
                        self.calls += calls
                    self.table(obj, section, at, start)
                    self.references(oi, section, at, size, start)
        return self

    def add(self, address, kind, blob, function, field, extra):
        if self.node.free(address, address + len(blob)):
            self.found.setdefault((address, len(blob)), (kind, blob, function, field, extra))

    def table(self, obj, section, at, start):
        address = self.node.fdes[start]['lsda']
        frame = obj.frame(section, at) if address is not None else None
        if not frame or not frame['lsda'] or any(t is not None for t in frame['types']):
            return
        if unwind.cause(frame, self.node.image.frame(start)) in ('equal', 'padding'):
            self.add(address, 'lsda', frame['lsda'], start, None, ())

    def resolve(self, oi, sym):
        """(object, section, value) that defines a symbol in this build."""
        obj = self.objects[oi]
        name, _, shndx, value, _ = obj.syms[sym]
        if shndx == 0:
            if obj.text(name) not in self.exported:
                return None
            oi, sym = self.exported[obj.text(name)]
            obj = self.objects[oi]
            _, _, shndx, value, _ = obj.syms[sym]
        return (oi, shndx, value) if 0 < shndx < len(obj.sh) else None

    def references(self, oi, section, at, size, start):
        obj, code = self.objects[oi], self.node.code(start)
        for place_, (kind, sym, addend) in obj.relocations(section).items():
            if not at <= place_ < at + size or kind not in (2, 9, 41, 42):
                continue
            home = self.resolve(oi, sym)
            if not home:
                continue
            doi, data, value = home
            flags = self.objects[doi].sh[data][2]
            if flags & 4 or not self.objects[doi].section_name(data).startswith(('.rodata', '.data.rel.ro')):
                continue
            field = place_ - at
            to = start + field + 4 + struct.unpack_from('<i', code, field)[0]
            if kind == 2:
                if addend < -4 or code[field - 1] & 0xc7 != 5:
                    continue
                inner = value + addend + 4
            else:
                if code[field - 2] != 0x8d:  # still a load through the GOT
                    slot = self.node.slots.get(to)
                    if not slot or slot[0] != 8:
                        continue
                    to = slot[1]
                inner = value
            if kind == 2 and doi == oi and self.jump(obj, section, at, size, start, field, data, to - inner):
                continue
            if flags & 0x10:
                self.literal(self.objects[doi], data, inner, to, start, field)
            elif self.equal(doi, data, to - inner, 0) is not None:
                self.keep(doi, data, to - inner, start, field, set())

    def jump(self, obj, section, at, size, start, field, data, base):
        cells, length = obj.relocations(data), obj.sh[data][5]
        if not cells or length % 4 or sorted(cells) != list(range(0, length, 4)):
            return False
        starts = set()
        for ref, (kind, sym, addend) in obj.relocations(section).items():
            if at <= ref < at + size and kind == 2 and obj.syms[sym][2] == data:
                starts.add(obj.syms[sym][3] + addend + 4)
        starts = sorted(starts)
        if starts[0] != 0 or starts[-1] >= length or any(s % 4 for s in starts):
            return False
        tables = []
        for first, end in zip(starts, starts[1:] + [length]):
            cases = []
            for cell in range(first, end, 4):
                kind, sym, addend = cells[cell]
                _, _, shndx, value, _ = obj.syms[sym]
                case = value + addend - (cell - first) - at
                if kind != 2 or shndx != section or not 0 <= case < size:
                    return False
                cases.append(case)
            tables.append((first, tuple(cases)))
        placed = place(base, start, tables)
        if self.node.read(base, length) == ('.rodata', placed) and self.node.table_starts(start, base, length) == starts:
            self.add(base, 'jump', placed, start, field, tuple(tables))
        return True

    def literal(self, obj, data, at, to, start, field):
        head, blob = obj.sh[data], obj.section(data)
        width = head[9] or 1
        if obj.relocations(data) or not 0 <= at < len(blob):
            return
        if head[2] & 0x20:
            if width != 1:
                return
            value = blob[at:blob.find(b'\0', at) + 1]
        else:
            to, at = to - at % width, at - at % width
            value = blob[at:at + width]
        if value and self.node.read(to, len(value)) == ('.rodata', value):
            self.add(to, 'literal', value, start, field, ())

    def equal(self, oi, data, base, depth):
        key = oi, data, base
        if key not in self.memo:
            if not depth:
                self.assumed = []
            self.memo[key] = None if depth > 40 else True  # a cycle holds until a member differs
            self.memo[key] = self.compare(oi, data, base, depth)
            self.assumed.append(key)
            if self.memo[key] is None and not depth:  # members of this walk may have relied on a refuted cycle
                for member in self.assumed:
                    if self.memo[member] is not None:
                        del self.memo[member]
        return self.memo[key]

    def compare(self, oi, data, base, depth):
        """(bytes, ((offset, target), ...)) when the complete input section is the node's at `base`."""
        obj = self.objects[oi]
        head, blob = obj.sh[data], bytes(obj.section(data))
        size = head[5]
        if head[1] != 1 or not size or head[2] & 0x10 or base % max(head[8], 1):
            return None
        section, node = self.node.read(base, size)
        if section not in ('.rodata', '.data.rel.ro') or node != blob:
            return None
        pointers = []
        for at, (kind, sym, addend) in sorted(obj.relocations(data).items()):
            slot, home = self.node.slots.get(base + at), self.resolve(oi, sym)
            if kind != 1 or not slot or slot[0] != 8 or not home or blob[at:at + 8] != bytes(8):
                return None
            doi, section, value = home
            other, to = self.objects[doi], slot[1]
            if other.sh[section][2] & 4:
                length, fde = self.sizes[doi].get((section, value)), self.node.fdes.get(to)
                if addend or length is None or not fde or fde['end'] - to != length \
                        or not self.equal_code(other, section, value, length, to):
                    return None
            elif self.equal(doi, section, to - addend - value, depth + 1) is None:
                return None
            pointers.append((at, to))
        if {at for at in range(size) if base + at in self.node.slots} != {at for at, _ in pointers}:
            return None
        return blob, tuple(pointers)

    def keep(self, oi, data, base, start, field, seen):
        """Keep an equal section and every data section it points to."""
        if (oi, data, base) in seen:
            return
        seen.add((oi, data, base))
        blob, pointers = self.memo[oi, data, base]
        if len(pointers) * 8 < len(blob):
            self.add(base, 'section', blob, start, field, pointers)
        for at, (_, sym, addend) in self.objects[oi].relocations(data).items():
            doi, section, value = self.resolve(oi, sym)
            if not self.objects[doi].sh[section][2] & 4:
                self.keep(doi, section, self.node.slots[base + at][1] - addend - value, start, field, seen)
