"""Compare compiled functions of relocatable objects with complete node #115 functions. MIT.

Static only. Every relocation field is followed: a call or GOT slot to its destination, constant data to its
bytes, and one compiled symbol may have one destination only.
"""
import hashlib
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from unwind_compare_115 import FIELDS, Object, differences, load_target  # noqa: E402

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = ROOT / 'artifacts/node/115/hl-node'
GOT, CALL, PCREL, ABS = (9, 41, 42), 4, 2, 1
# Runtime functions behind GOT slots, as resolved by .rela.dyn and named by earlier packets.
RUNTIME = {0x64df480: '_rjem_malloc', 0x64df490: 'handle_alloc_error', 0x64df4a0: '_rjem_sdallocx',
           0x64df4c0: 'panic_in_cleanup', 0x64df508: 'memcpy', 0x64df568: 'memmove', 0x64df730: '9panicking5panic',
           0x64df830: '13unwrap_failed', 0x63f0a50: '_Unwind_Resume'}


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Node:
    def __init__(self):
        self.image = load_target()
        self.data = self.image.data
        if not (sha(self.data) == TARGET):
            raise AssertionError()
        phoff, = struct.unpack_from('<Q', self.data, 32)
        count, = struct.unpack_from('<H', self.data, 56)
        heads = [struct.unpack_from('<IIQQQQQQ', self.data, phoff + 56 * i) for i in range(count)]
        self.segments = [(h[3], h[5], h[2]) for h in heads if h[0] == 1]
        self.relative = {}
        s = self.image.secs['.rela.dyn']
        for at, info, add in struct.iter_unpack('<QQq', self.data[s['offset']:s['offset'] + s['size']]):
            if info & 0xffffffff == 8:
                self.relative[at] = add

    def read(self, va, size):
        for start, length, offset in self.segments:
            if start <= va and va + size <= start + length:
                return self.data[offset + va - start:offset + va - start + size]
        raise ValueError(hex(va))

    def size(self, va):
        f = self.image.fdes[va]
        return f['end'] - f['start']


class Build:
    def __init__(self, directory):
        self.functions, self.hashes = {}, {}
        for path in sorted(Path(directory).glob('*.rcgu.o')):
            data = path.read_bytes()
            self.hashes[path.name] = sha(data)
            obj = Object(data)
            for names, section, offset, size in obj.functions():
                for name in names:
                    self.functions[name] = (obj, section, offset, size)

    def code(self, name):
        obj, section, offset, size = self.functions[name]
        rels = [(at - offset, *r) for at, r in sorted(obj.relocations(section).items()) if offset <= at < offset + size]
        return obj.body(section, offset, size)[0], rels

    def find(self, fragments):
        hits = [n for n in self.functions if all(f in n for f in fragments)]
        if not (len(hits) == 1):
            raise AssertionError((fragments, hits))
        return hits[0]


def masked(code, rels, raw):
    """Offsets that differ outside relocation fields, and the number of bytes outside them."""
    skip = {i for at, kind, *_ in rels for i in range(at, at + (8 if kind == ABS else 4))}
    if len(code) != len(raw):
        return None, 0
    return [i for i in range(len(raw)) if i not in skip and code[i] != raw[i]], len(raw) - len(skip)


def check_data(node, obj, section, offset, va, seen):
    """Constant data: equal bytes, pointers followed through .rela.dyn. Returns the bytes checked."""
    if (section, offset, va) in seen:
        return seen[section, offset, va]
    key = section, offset, va
    body = obj.section(section)
    if obj.sh[section][2] & 0x20:  # merged strings: one text up to its terminator
        body, offset = body[offset:body.index(0, offset) + 1], 0
    if not (offset == 0 and body):
        raise AssertionError('whole constant section')
    rels = obj.relocations(section)
    raw = bytearray(node.read(va, len(body)))
    for at, (kind, sym, add) in rels.items():
        if not (kind == ABS):
            raise AssertionError()
        raw[at:at + 8] = body[at:at + 8]
        _, _, inner, value, _ = obj.syms[sym]
        if not (obj.section_name(inner).startswith('.rodata')):
            raise AssertionError(obj.section_name(inner))
        check_data(node, obj, inner, value + add, node.relative[va + at], seen)
    seen[key] = len(body)
    if not (raw == body):
        raise AssertionError(f'constant {va:#x}')
    return len(body)


def compare(node, build, name, va, helpers, log=print):
    """One compiled function against the node function at va. helpers: destination -> name fragments."""
    code, rels = build.code(name)
    raw = node.read(va, node.size(va))
    bad, outside = masked(code, rels, raw)
    if not (bad == []):
        raise AssertionError((hex(va), len(code), len(raw), bad and bad[:8]))
    obj, section, offset, _ = build.functions[name]
    have, want = obj.frame(section, offset), node.image.frame(va)
    if not (differences(have, want) == []):
        raise AssertionError((hex(va), differences(have, want)))
    fields, refs, bound, seen = [], [], {}, {}
    for at, kind, sym, add in rels:
        if not (kind in (*GOT, CALL, PCREL) and add == -4):
            raise AssertionError()
        dest = va + at + 4 + struct.unpack_from('<i', raw, at)[0]
        label = obj.symbol(sym)
        if not (bound.setdefault(label, dest) == dest):
            raise AssertionError((label, dest))
        fields.append(dict(offset=at, width=4, kind=kind, addend=add))
        row = dict(destination=dest, symbol=label)
        if dest in RUNTIME:
            if not (RUNTIME[dest] in label):
                raise AssertionError((hex(dest), label))
            row['resolved'] = node.relative.get(dest) or node.image.slots.get(dest) or RUNTIME[dest]
        elif label in build.functions:
            if kind in GOT:
                dest = node.relative[dest]
            if not (all(f in label for f in helpers[dest])):
                raise AssertionError((hex(dest), label))
            inner, inner_rels = build.code(label)
            wrong, _ = masked(inner, inner_rels, node.read(dest, node.size(dest)))
            row.update(resolved=dest, helper_size=node.size(dest), compiled_size=len(inner), helper_equal=wrong == [])
            log('  helper', hex(dest), node.size(dest), 'compiled', len(inner), 'equal', wrong == [], label[:110])
        else:
            if not (kind == PCREL):
                raise AssertionError((hex(at), label, hex(dest)))
            _, _, data, value, _ = obj.syms[sym]
            row['data_bytes'] = check_data(node, obj, data, value, dest, seen)
        refs.append(row)
    if not (len(set(bound.values())) == len(bound)):
        raise AssertionError('two symbols, one destination')
    equal = sum(a == b for a, b in zip(code, raw))
    log(hex(va), len(raw), 'raw', equal, 'outside fields', outside, '/', outside, 'fields', len(rels), 'unwind equal')
    return code, dict(start=va, end=va + len(raw), symbol=name, source_body_sha256=sha(code), target_body_sha256=sha(raw),
                      comparison=dict(bytes=len(raw), raw_equal_bytes=equal, non_relocation_bytes=outside,
                                      equal_non_relocation_bytes=outside, relocation_qualified=True),
                      relocations=fields, references=refs,
                      unwind={f: want[f].hex() if isinstance(want[f], bytes) else str(want[f]) for f in FIELDS})


def negative_controls(node, code, rels, va, log=print):
    """Each changed byte outside the fields, a shifted start and a wrong length must be rejected."""
    raw = node.read(va, len(code))
    skip = {i for at, *_ in rels for i in range(at, at + 4)}
    rejected = 0
    for i in range(len(raw)):
        if i not in skip:
            changed = bytearray(raw)
            changed[i] ^= 1
            if not (masked(code, rels, bytes(changed))[0] == [i]):
                raise AssertionError()
            rejected += 1
    for delta in (-1, 1):
        if not (masked(code, rels, node.read(va + delta, len(code)))[0]):
            raise AssertionError()
    if not (masked(code, rels, raw[:-1])[0] is None):
        raise AssertionError()
    log('controls', hex(va), rejected, 'changed bytes, 2 shifts and 1 truncation rejected')


def twins(node, code, rels):
    """All node functions of this size that are equal outside the relocation fields."""
    return [va for va in sorted(node.image.fdes) if node.size(va) == len(code) and masked(code, rels, node.read(va, len(code)))[0] == []]
