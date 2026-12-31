"""What every relocation field of a storage window names: in the compiled objects and in node #115.

The operand is read from #115 and its destination compared with what the compiled symbol is. Classes:
  code      function: same size and same bytes outside relocation fields, and its own callees agree (deep.py)
  data      constant: same bytes; pointer words are compared by what they point to
  table     relative table: every entry leads to the arm or the text it leads to in the compiled function
  symbol    the same dynamic symbol, entry point of the linked jemalloc or registered librocksdb function
  location  panic Location with the same path (below the crate or /rustc/<hash>), line and column
  position  panic Location with another path, line or column: the harness file is not the original file
  cell      writable static; its content is set at run time, only the section is compared
  callees   function: same bytes outside relocation fields, but a callee of it is not equal
  other     anything else: the compiled referent is not what #115 names
"""
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT, WI = HERE.parents[2], HERE.parent
sys.path[:0] = [str(ROOT / 'tools'), str(WI / 'RE-009-node115-storage-4of4-dec24-raw-equal-wave3')]
import deep  # noqa: E402
import placer  # noqa: E402
import raw_equal  # noqa: E402
import rules  # noqa: E402

uc, plain, require = placer.uc, raw_equal.plain, raw_equal.require
GOT = (placer.GOTPCREL, placer.GOTPCRELX, placer.REX_GOTPCRELX)
SAME = ('code', 'data', 'table', 'symbol', 'location')


def path_tail(path):
    """Source path without the build folder, the compiler hash and the version of a vendored crate."""
    path = re.sub(r'^/rustc/[0-9a-f]+/|^.*/lib/rustlib/src/rust/', '', path)
    crate = re.fullmatch(r'.*/(?:z_)?vendor/(.*)', path)
    return re.sub(r'^([a-z][\w-]*?)-\d+\.\d+[^/]*/', r'\1/', crate[1]) if crate else path


class Target:
    """Node #115 read as data."""

    def __init__(self):
        self.elf = uc.load_target()
        self.node = placer.Node(self.elf, [])
        self.imports = {slot: name for name, slots in self.node.imports.items() for slot in slots}
        self.plt = {va: name for name, va in self.node.plt.items()}
        self.native = {}
        for name, (hot, _) in rules.native_names().items():
            self.native.update({va: name for va in hot})

    def section(self, va):
        return next((n for n, s in self.elf.secs.items() if s['address'] and s['address'] <= va < s['address'] + s['size']
                     and n != '.tbss'), None)

    def read(self, va, size):
        s = self.elf.secs[self.section(va)]
        at = s['offset'] + va - s['address']
        return self.elf.data[at:at + size]

    def destination(self, start, offset, kind, delta):
        """(address, imported name) that the field at start + offset names; delta: operand beyond the referent."""
        field = start + offset
        to = field + struct.unpack('<i', self.read(field, 4))[0] + 4 - delta
        if self.section(to) == '.got':  # also a GOTPCRELX field: here the linker kept the slot
            require(kind in GOT, f'{field:#x}: slot read by a field of kind {kind}')
            return (None, self.imports[to]) if to in self.imports else (self.node.pointer[to], None)
        return (None, self.plt[to]) if to in self.plt else (to, None)

    def location(self, va):
        """[path, line, column] of a panic Location."""
        if va % 8 or self.section(va) != '.data.rel.ro' or self.section(self.node.pointer.get(va, 0)) != '.rodata':
            return None
        size, line, column = struct.unpack('<QII', self.read(va + 8, 16))
        text = self.read(self.node.pointer[va], size) if 0 < size < 400 else b''
        return [text.decode(), line, column] if text.isascii() and text.endswith(b'.rs') else None


def compiled(engine, obj, index, add, home):
    """(delta, referent) of a compiled field."""
    name, owner, sec, value, size, kind = engine.symbol(obj, index)
    if owner is None:
        return add + 4, {'undefined': name}
    label = owner.section_name(sec)
    pool = re.search(r'\.cst(\d+)', label)
    whole = kind == placer.SECTION or bool(pool)
    at, delta = (value + add + 4, 0) if whole else (value, add + 4)
    if label.startswith('.text'):
        found = [f for f in owner.functions() if f[1:3] == (sec, at)]
        require(found, f'{label}+{at:#x}: not a function')
        names, _, _, length = found[0]
        body, fields = owner.body(sec, at, length)
        return delta, {'function': plain(sorted(names)[0]), 'size': length, 'fields': [f[0] for f in fields],
                       'sha256': hashlib.sha256(raw_equal.closure.masked(body, fields)).hexdigest()}
    if owner.sh[sec][2] & 1 and not label.startswith('.data.rel.ro'):
        return delta, {'cell': plain(name or label)}
    data = owner.section(sec)
    if pool:
        delta, at, size = at % int(pool[1]), at - at % int(pool[1]), int(pool[1])
    elif owner.sh[sec][2] & rules.MERGE_STRINGS == rules.MERGE_STRINGS:
        size = data.index(b'\0', at) + 1 - at
    data = data[at:at + size if size else None]
    rels = {a - at: r for a, r in owner.relocations(sec).items() if at <= a < at + len(data)}
    if rels and all(r[0] == placer.PC32 for r in rels.values()):
        require(len(rels) * 4 == len(data), 'relative table')
        places = [(a, engine.symbol(owner, i), plus - a) for a, (_, i, plus) in sorted(rels.items())]
        if any(s[1] is not None and s[1] is not home[0] or s[2] != home[1] for _, s, _ in places):  # not our arms: text
            texts = []
            for a, (_, holder, part, value, length, _), plus in places:
                pool = re.search(r'\.cst(\d+)', holder.section_name(part))
                text = holder.section(part)[value + plus:]
                texts.append(text[:int(pool[1]) if pool else length or len(text)].hex())
            return delta, {'texts': texts}
        arms = [s[3] + plus - home[2] for _, s, plus in places]
        return delta, {'arms': arms}
    if len(data) == 24 and list(rels) == [0]:
        text = engine.symbol(owner, rels[0][1])
        length, line, column = struct.unpack('<QII', data[8:])
        path = text[1].section(text[2])[text[3] + rels[0][2]:][:length] if length < 400 else b''
        if path.isascii() and path.endswith(b'.rs'):
            # the checkout path is not evidence
            return delta, {'location': [path.decode().replace(str(ROOT), '.'), line, column]}
    return delta, {'data': data.hex(), 'pointers': sorted(rels)}


def judge(target, start, field, found=None):
    """The class of a recorded field, from the record and #115. found: result of the callee and pointer search."""
    ref, to = field['compiled'], field['to']
    name = ref.get('undefined') or ref.get('function', '')
    entry = placer.JEMALLOC.get(name.removeprefix('_rjem_'))  # some harnesses leave out the prefix, some have a stub
    if to.startswith('0x') and entry == int(to, 16) or 'undefined' in ref and name in (
            to, target.native.get(int(to, 16) if to.startswith('0x') else None)):
        return 'symbol'
    if 'undefined' in ref:
        return 'other'
    if not to.startswith('0x'):
        return 'other'
    va = int(to, 16)
    if 'cell' in ref:
        return 'cell' if target.section(va) in ('.data', '.bss') else 'other'
    if 'function' in ref:
        fde = target.elf.fdes.get(va)
        if not fde or fde['end'] - va != ref['size']:
            return 'other'
        code = raw_equal.closure.masked(target.read(va, ref['size']), [(a, 4) for a in ref['fields']])
        if hashlib.sha256(code).hexdigest() != ref['sha256']:
            return 'other'
        return 'code' if field['class'] == 'code' or found else 'callees'
    if 'arms' in ref:
        entries = struct.unpack(f"<{len(ref['arms'])}i", target.read(va, 4 * len(ref['arms'])))
        return 'table' if [va + e - start for e in entries] == ref['arms'] else 'other'
    if 'texts' in ref:
        entries = struct.unpack(f"<{len(ref['texts'])}i", target.read(va, 4 * len(ref['texts'])))
        return 'table' if all(target.read(va + e, len(text) // 2).hex() == text
                              for e, text in zip(entries, ref['texts'])) else 'other'
    if 'location' in ref:
        have = target.location(va)
        if not have:
            return 'other'
        want = ref['location']
        return 'location' if [path_tail(have[0]), *have[1:]] == [path_tail(want[0]), *want[1:]] else 'position'
    data = bytes.fromhex(ref['data'])
    mask = [(a, 8) for a in ref['pointers']]
    same = raw_equal.closure.masked(target.read(va, len(data)), mask) == raw_equal.closure.masked(data, mask)
    return 'data' if same and (not mask or field['class'] == 'data' or found) else 'other'


def windows(folder, target, wanted, library):
    """Records of every wanted window whose code a program under the folder contains."""
    groups, sizes, out = defaultdict(list), defaultdict(list), []
    for start in wanted:
        sizes[target.elf.fdes[start]['end'] - start].append(start)
    for path in sorted(Path(folder).rglob('*.o')):
        data = path.read_bytes()
        if 'no-opt' not in path.name and data[:4] == b'\x7fELF' and struct.unpack_from('<HH', data, 16) == (1, 62):
            groups[path.parent, path.name.split('.')[0]].append(data)
    for key in sorted(groups):
        build, hits = placer.Build(groups[key], library), []
        for obj in build.objects:
            for names, sec, offset, size in obj.functions():
                for start in sizes.get(size, ()):
                    body, fields = obj.body(sec, offset, size)
                    code = target.elf.body(start, size)
                    if uc.same_code(body, fields, code) and obj.relaxed(sec, offset, body, code):
                        hits.append((start, obj, sec, offset, size, sorted(names)[0], body, fields))
        if not hits:
            continue
        engine = deep.Placer(target.node, build)
        for start, obj, sec, offset, size, name, body, masks in hits:
            engine.home, rows, placed = (obj, sec, offset, start), [], bytearray(body)
            for at, (kind, index, add) in sorted(obj.relocations(sec).items()):
                if not offset <= at < offset + size:
                    continue
                require(kind in placer.KINDS, f'{start:#x}: relocation kind {kind}')
                delta, ref = compiled(engine, obj, index, add, engine.home)
                to, imported = target.destination(start, at - offset, kind, delta)
                row = {'offset': at - offset, 'kind': kind, 'delta': delta, 'to': imported or hex(to), 'compiled': ref,
                       'class': ''}
                place = start + at - offset
                found = place + target.node.displacement(place) in engine.values(obj, kind, index, add)
                row['class'] = judge(target, start, row, found)
                rows.append(row)
                if found:  # one of the operands derived from the content of the compiled referent
                    placed[at - offset:at - offset + 4] = struct.pack('<i', target.node.displacement(place))
            out.append({'start': hex(start), 'bytes': size, 'symbol': plain(name), 'fields': rows,
                        'sha256': hashlib.sha256(raw_equal.closure.masked(body, masks)).hexdigest(),
                        'body': placed.hex()})
    return out


def best(records):
    """One record per window: the one with the most equal fields; ties by harness name."""
    chosen = {}
    for row in sorted(records, key=lambda r: (-sum(f['class'] in SAME for f in r['fields']), r['harness'], r['symbol'],
                                              json.dumps(r['fields'], sort_keys=True))):
        chosen.setdefault(row['start'], row)
    return [chosen[s] for s in sorted(chosen, key=lambda s: int(s, 16))]
