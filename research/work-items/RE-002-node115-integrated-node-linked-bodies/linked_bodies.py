#!/usr/bin/env python3
"""Which function bodies of the linked src/hl-node executable also occur in node #115?

Registered byte windows compare functions built by separate probe crates. This
script instead takes the one linked release executable and looks for each of its
FDE bodies among the FDE bodies of the captured #115 executable.

Stage 1 (masked): same FDE length and the same bytes outside two operand kinds,
  RIP-relative disp32 and direct call/jump rel32 that leaves the function.
Stage 2 (consistent): every masked operand must also agree on what it names:
  a function -> the two callees are themselves a surviving pair; an import ->
  the same symbol; data -> the same section. A .rodata operand must also start
  with the same four bytes or, for a jump table, lead to the same offsets in the
  function. Pairs that fail are removed until nothing changes. The rest of the
  constants, vtables and writable data are not compared.

Neither executable is run.
"""
import argparse
import bisect
import collections
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SMALL = 32  # bodies shorter than this are reported apart: they are mostly generic


class Elf:
    def __init__(self, path):
        self.data = data = Path(path).read_bytes()
        self.sha256 = hashlib.sha256(data).hexdigest()
        if data[:6] != b'\x7fELF\x02\x01':
            raise ValueError('not a little-endian ELF64 file')
        shoff, = struct.unpack_from('<Q', data, 40)
        entsize, count, strndx = struct.unpack_from('<HHH', data, 58)
        raw = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * entsize) for i in range(count)]
        names = raw[strndx][4]
        self.sections = {}
        self.alloc = []
        for name, kind, flags, addr, off, size, *_ in raw:
            label = self.cstr(names + name)
            self.sections[label] = (addr, off, size)
            if flags & 2 and size and not (flags & 0x400 and kind == 8):
                self.alloc.append((addr, size, label))
        self.alloc.sort()
        self.read_imports()
        self.read_fdes()

    def cstr(self, off):
        return self.data[off:self.data.index(0, off)].decode('utf-8', 'replace')

    def section_of(self, va):
        i = bisect.bisect_right(self.alloc, (va, 1 << 62, '')) - 1
        if i >= 0 and va < self.alloc[i][0] + self.alloc[i][1]:
            return self.alloc[i][2]
        return None

    def read_imports(self):
        """GOT slots by symbol or by relative address, then PLT stubs by symbol."""
        _, sym, _ = self.sections['.dynsym']
        _, strings, _ = self.sections['.dynstr']
        self.slot = {}
        for table in ('.rela.dyn', '.rela.plt'):
            _, off, size = self.sections[table]
            for at in range(off, off + size, 24):
                where, info, addend = struct.unpack_from('<QQq', self.data, at)
                if info & 0xffffffff == 8:
                    self.slot[where] = ('address', addend)
                elif info >> 32:
                    name, = struct.unpack_from('<I', self.data, sym + (info >> 32) * 24)
                    self.slot[where] = ('import', self.cstr(strings + name))
        self.plt = {}
        addr, off, size = self.sections['.plt']
        for at in range(0, size - 5, 16):
            if self.data[off + at:off + at + 2] == b'\xff\x25':
                disp, = struct.unpack_from('<i', self.data, off + at + 2)
                self.plt[addr + at] = self.slot.get(addr + at + 6 + disp)

    def read_fdes(self):
        """(start, length) of every FDE; both files use pcrel|sdata4 (0x1b)."""
        addr, off, size = self.sections['.eh_frame']
        encoding = {}
        fdes = {}
        at = 0
        while at + 4 <= size:
            length, = struct.unpack_from('<I', self.data, off + at)
            if length == 0:
                at += 4
                continue
            if length == 0xffffffff:
                raise ValueError('64-bit CFI record')
            ident, = struct.unpack_from('<I', self.data, off + at + 4)
            if ident == 0:
                encoding[at] = self.cie_encoding(off + at + 8)
            else:
                if encoding[at + 4 - ident] != 0x1b:
                    raise ValueError('unexpected FDE pointer encoding')
                begin, span = struct.unpack_from('<iI', self.data, off + at + 8)
                if span:
                    fdes[addr + at + 8 + begin] = span
            at += 4 + length
        self.fdes = fdes

    def cie_encoding(self, at):
        augmentation = self.cstr(at + 1)
        at += 2 + len(augmentation)

        def skip(pos):
            while self.data[pos] & 0x80:
                pos += 1
            return pos + 1
        at = skip(skip(skip(at)))          # code align, data align, return register
        if not augmentation.startswith('z'):
            return 0
        at = skip(at)
        for letter in augmentation[1:]:
            if letter == 'R':
                return self.data[at]
            if letter == 'P':
                if self.data[at] & 0xf not in (0xb, 0x3):
                    raise ValueError('unexpected personality encoding')
                at += 5
            elif letter == 'L':
                at += 1
        return 0

    def body(self, start):
        addr, off, size = self.text_like(start)
        begin = off + start - addr
        return self.data[begin:begin + self.fdes[start]]

    def bytes_at(self, va, size):
        addr, off, _ = self.sections[self.section_of(va)]
        return self.data[off + va - addr:off + va - addr + size]

    def text_like(self, va):
        return self.sections[self.section_of(va)]

    def symbols(self):
        _, off, size = self.sections['.symtab']
        _, strings, _ = self.sections['.strtab']
        out = {}
        for at in range(off, off + size, 24):
            name, info, _, _, value, _ = struct.unpack_from('<IBBHQQ', self.data, at)
            if info & 15 == 2 and value:
                out.setdefault(value, self.cstr(strings + name))
        return out

    def names(self, va):
        """What an address operand refers to, in terms comparable across files."""
        if va in self.fdes:
            return ('function', va)
        if va in self.plt and self.plt[va]:
            return self.plt[va]
        section = self.section_of(va)
        if section == '.got' and va in self.slot:
            kind, value = self.slot[va]
            if kind == 'import':
                return (kind, value)
            return self.names(value)
        if section in (None, '.text', '.plt', '.init', '.fini'):
            return ('unresolved', va)
        return ('data', section)


def operands(md, code, start):
    """Offsets of the masked 4-byte fields with the offset of the next instruction."""
    from capstone import CS_GRP_CALL, CS_GRP_JUMP
    from capstone.x86 import X86_OP_IMM, X86_REG_RIP
    out = []
    end = 0
    for ins in md.disasm(code, start):
        at = ins.address - start
        end = at + ins.size
        if ins.disp_offset and ins.modrm & 0xc7 == 5 and any(
                o.type == 3 and o.mem.base == X86_REG_RIP for o in ins.operands):
            out.append((at + ins.disp_offset, end))
        elif ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP):
            op = ins.operands[0]
            if op.type == X86_OP_IMM and ins.imm_size == 4 and not start <= op.imm < start + len(code):
                out.append((at + ins.imm_offset, end))
    if end != len(code):
        raise ValueError(f'undecoded bytes at {start + end:#x}')
    return out


def masked(code, fields):
    buf = bytearray(code)
    for at, _ in fields:
        buf[at:at + 4] = b'\0\0\0\0'
    return bytes(buf)


def jump_table(elf, start, va):
    """Offsets in the function reached by a relative jump table at va, or []."""
    out = []
    while elf.section_of(va + 4 * len(out)) == '.rodata':
        step, = struct.unpack('<i', elf.bytes_at(va + 4 * len(out), 4))
        if not 0 <= va + step - start < elf.fdes[start]:
            break
        out.append(va + step - start)
    return out


def same_constant(ours, a, va, target, b, vb):
    if ours.section_of(va) != '.rodata':
        return True
    table = jump_table(ours, a, va)
    if table:
        return jump_table(target, b, vb)[:len(table)] == table
    return ours.bytes_at(va, 4) == target.bytes_at(vb, 4)


def same_reference(a, b, pairs):
    if a[0] != b[0] or a[0] == 'unresolved':
        return False
    if a[0] == 'function':
        return b[1] in pairs.get(a[1], ())
    return a[1] == b[1]


def match(ours, target):
    from capstone import CS_ARCH_X86, CS_MODE_64, Cs
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    by_length = collections.defaultdict(list)
    for start, size in target.fdes.items():
        by_length[size].append(start)
    fields, pairs, skipped = {}, {}, []
    for start in sorted(ours.fdes):
        code = ours.body(start)
        try:
            fields[start] = operands(md, code, start)
        except ValueError as err:
            skipped.append(str(err))
            continue
        want = masked(code, fields[start])
        hits = {t for t in by_length[len(code)] if masked(target.body(t), fields[start]) == want}
        if hits:
            pairs[start] = hits
    first = {k: set(v) for k, v in pairs.items()}

    def address(elf, start, at, end):
        return start + end + struct.unpack_from('<i', elf.body(start), at)[0]
    refs = {}
    for a in list(pairs):
        for b in list(pairs[a]):
            places = [(address(ours, a, *f), address(target, b, *f)) for f in fields[a]]
            refs[a, b] = [(ours.names(x), target.names(y)) for x, y in places]
            if not all(x[0] != 'data' or y[0] != 'data' or x[1] != y[1] or same_constant(ours, a, va, target, b, vb)
                       for (x, y), (va, vb) in zip(refs[a, b], places)):
                pairs[a].discard(b)
        if not pairs[a]:
            del pairs[a]
    changed = True
    while changed:
        changed = False
        for a in list(pairs):
            keep = {b for b in pairs[a] if all(same_reference(x, y, pairs) for x, y in refs[a, b])}
            if keep != pairs[a]:
                changed = True
                pairs[a] = keep
                if not keep:
                    del pairs[a]
    return first, pairs, skipped, fields


def origin(symbol, first_party):
    """Class of a function by the first component of its legacy-mangled name.

    own: a first-party module, a trait method of a first-party type, or a
    first-party trait implemented for a library type. library: everything else in
    Rust, including drop glue and library generics instantiated with first-party
    types. The precompiled standard library uses v0 names (_R). native: C.
    """
    if symbol is None:
        return 'unnamed'
    if symbol.startswith('_R'):
        return 'library'
    found = re.match(r'_ZN(\d+)', symbol)
    if not found:
        return 'native'
    begin = found.end()
    head = symbol[begin:begin + int(found[1])]
    words = re.findall(r'[A-Za-z_][A-Za-z0-9_]*', re.sub(r'\$[A-Za-z0-9]+\$', ' ', head))
    if any(word in first_party for word in words):
        return 'own'
    return 'library'


def local_crates():
    """Crate names of every non-vendored manifest under src/."""
    names = set()
    for manifest in sorted((ROOT / 'src').rglob('Cargo.toml')):
        if any(part.startswith('vendor') for part in manifest.parts):
            continue
        for name in re.findall(r'^name\s*=\s*"([^"]+)"', manifest.read_text(), re.M):
            names.add(name.replace('-', '_'))
    return names


def windows():
    """#115 rows of the byte registry: its index file and every shard the index lists."""
    index = json.loads((ROOT / 'research/byte-windows.json').read_text())
    for doc in [index] + [json.loads((ROOT / shard).read_text()) for shard in index['shards']]:
        for row in doc['windows']:
            if row['target'] == 'node115' and row.get('comparison_mode') != 'extent-mismatch':
                yield row


def registered():
    """Window starts in the byte registry, first-party and dependency."""
    first, dependency = set(), set()
    for row in windows():
        (dependency if row.get('dependency') else first).add(row['start'])
    return first, dependency


def measure(path):
    ours, target = Elf(path), Elf(TARGET)
    if target.sha256 != TARGET_SHA256:
        raise ValueError('not the #115 executable')
    first, final, skipped, fields = match(ours, target)
    if skipped:
        raise ValueError(f'{len(skipped)} bodies not decoded: {skipped[0]}')
    symbols, crates = ours.symbols(), local_crates()
    own_windows, dep_windows = registered()
    groups, hits = {}, []
    for start, size in sorted(ours.fdes.items()):
        if ours.section_of(start) != '.text':
            continue
        symbol = symbols.get(start)
        kind = origin(symbol, crates)
        near, exact = first.get(start, set()), final.get(start, set())
        key = f"{kind}/{'small' if size < SMALL else 'large'}"
        row = groups.setdefault(key, collections.Counter())
        row.update(functions=1, bytes=size, masked=int(bool(near)), masked_bytes=size * bool(near),
                   consistent=int(bool(exact)), consistent_bytes=size * bool(exact))
        if near and kind == 'own':
            hits.append({
                'symbol': re.sub(r'17h[0-9a-f]{16}E.*$', 'E', symbol), 'size': size,
                'masked_targets': len(near), 'consistent_targets': [hex(t) for t in sorted(exact)],
                'first_target': hex(min(exact or near)),
                'fields': [at for at, _ in fields[start]],
                'masked_body': masked(ours.body(start), fields[start]).hex(),
            })
    reached = {name: set().union(*found.values()) if found else set()
               for name, found in (('masked', first), ('consistent', final))}
    return {
        'sha256': ours.sha256, 'text_bytes': ours.sections['.text'][2],
        'groups': {k: dict(groups[k]) for k in sorted(groups)},
        'registered_first_party_windows': len(own_windows),
        'registered_first_party_windows_reached': {k: len(v & own_windows) for k, v in reached.items()},
        'registered_dependency_windows_reached': {k: len(v & dep_windows) for k, v in reached.items()},
        'first_party_hits': sorted(hits, key=lambda h: (-h['size'], h['symbol'])),
    }


def check(doc, target):
    """Replay the recorded first-party hits against the captured executable."""
    if doc['target_sha256'] != TARGET_SHA256 or target.sha256 != TARGET_SHA256:
        raise ValueError('wrong target')
    count = 0
    for label, run in doc['runs'].items():
        own = [v for k, v in run['groups'].items() if k.startswith('own/')]
        for key, count_hits in (('masked', len(run['first_party_hits'])),
                                ('consistent', sum(bool(h['consistent_targets']) for h in run['first_party_hits']))):
            if sum(v[key] for v in own) != count_hits:
                raise ValueError(f'{label}: {key} hit count differs from the group totals')
        for hit in run['first_party_hits']:
            for where in {hit['first_target'], *hit['consistent_targets']}:
                start = int(where, 16)
                if target.fdes.get(start) != hit['size']:
                    raise ValueError(f'{where}: not a #115 FDE of {hit["size"]} bytes')
                if masked(target.body(start), [(at, 0) for at in hit['fields']]).hex() != hit['masked_body']:
                    raise ValueError(f'{where}: body differs')
                count += 1
    return count


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--run', nargs='+', metavar='LABEL=ELF', help='measure built executables, rewrite records.json')
    parser.add_argument('--self-match', metavar='ELF', help='control: an executable must match itself completely')
    args = parser.parse_args()
    records = HERE / 'records.json'
    if args.self_match:
        one = Elf(args.self_match)
        _, final, skipped, _ = match(one, one)
        lost = [a for a in one.fdes if a not in final.get(a, ())]
        print(f'self-match: {len(one.fdes)} bodies, {len(lost)} lost, {len(skipped)} not decoded')
        return bool(lost or skipped)
    if args.run:
        runs = {label: measure(path) for label, path in (item.split('=', 1) for item in args.run)}
        doc = {'schema_version': 1, 'target_sha256': TARGET_SHA256, 'small_below': SMALL, 'runs': runs}
        records.write_text(json.dumps(doc, indent=1) + '\n')
    doc = json.loads(records.read_text())
    print(f'{check(doc, Elf(TARGET))} recorded first-party body placements replayed on #115')
    for label, run in doc['runs'].items():
        for key, row in run['groups'].items():
            print(label, key, *(f'{k}={v}' for k, v in row.items()))
        print(label, 'registered first-party windows reached', run['registered_first_party_windows_reached'],
              'of', run['registered_first_party_windows'], '; dependency', run['registered_dependency_windows_reached'])
    return 0


if __name__ == '__main__':
    sys.exit(main())
