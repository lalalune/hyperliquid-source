#!/usr/bin/env python3
"""Compare the unwind record of one compiled function with its node #115 counterpart (#11364).

  unwind_compare_115.py COMPILED SYMBOL ADDRESS

COMPILED is an x86-64 ELF relocatable object, or a linked image that still has .symtab. The record
is the .eh_frame FDE (address range, call frame program), its CIE with the personality routine, and
the .gcc_except_table entry. Link-time pointers are resolved and compared by what they name: the
personality and the type entries by symbol, the CIE by content, the LSDA by its table. Everything
else is compared byte for byte. LLVM pads the last FDE of an object file to eight bytes and every
other one to four, so four extra DW_CFA_nop bytes say where a function sits in its object. They are
reported as 'padding', apart from 'equal' and only when one of the two sides is padded that way.

Both files are parsed, never executed.
"""
import argparse
from collections import defaultdict
import hashlib
from pathlib import Path
import struct
import sys

from byte_progress import relaxation_bytes
from elf_index import sections
from fde_extents import INDIRECT_PCREL_SDATA4, PCREL_SDATA4, eh_frame_records, parse_cie, sdata4, sleb, uleb


def _get_strict(value, key, *args):
    """mapping .get(key[, default]) refusing an empty computed key.

    A computed key that silently collapsed to "" (a missing field
    name, a stripped config entry, an empty marker) never fails:
    {"a": 1}.get("") returns None and {"a": 1}.get("", 0) returns
    the default, indistinguishable from a legitimately absent key,
    so the defect surfaces far downstream as a missing value
    instead of where the key was produced. Reject an empty
    str/bytes key; every other call (non-empty key, non-text keys
    such as int/None/tuple, and the optional default) delegates
    unchanged.
    """
    if isinstance(key, (str, bytes)) and not key:
        raise ValueError(
            "get key is empty; refusing silent default lookup on %r"
            % (value,))
    return value.get(key, *args)



ROOT = Path(__file__).resolve().parents[1]
TARGET = 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
# The node has no .symtab. 0x5cad7b0 is registered as raw-equal to the rustc 1.95.0 personality.
TARGET_NAMES = {0x5cad7b0: 'rust_eh_personality'}
OMIT = 0xff
R_64, R_PC32, R_RELATIVE = 1, 2, 8
# Relocation kinds that fill eight bytes; all other kinds used in .text fill four.
WIDE = {1, 16, 17, 18, 24, 25, 27, 28, 29}
# Bytes before and after a field that LLD may rewrite (GOTPCRELX, TLS GD and IE), by relocation kind.
RELAXABLE = {41: (2, 0), 42: (3, 0), 19: (4, 8), 22: (3, 0)}
RELAXATIONS_BY_KIND = {41: ('gotpcrelx-mov-lea', 'gotpcrelx-call'), 42: ('gotpcrelx-mov-lea',),
                       19: ('tlsgd-gd-le', 'tlsgd-gd-ie'), 22: ('gottpoff-ie-le',)}
FIELDS = ('range', 'cfa', 'cie', 'personality', 'lsda', 'types')


def require(ok, message):
    if type(ok) is not bool:
        raise ValueError('require condition must be exact bool')
    if type(message) is not str:
        raise ValueError('require message must be exact str')
    if not ok:
        raise ValueError(message)


def plain(name):
    """The routine a DW.ref slot names; rustc 1.95.0 mangles the personality in the v0 scheme."""
    name = name.removeprefix('DW.ref.')
    return 'rust_eh_personality' if name.endswith('rust_eh_personality') else name


def action_chain(data, table, limit, action):
    pos, seen, filters = table + action - 1, set(), []
    while True:
        require(table <= pos < limit and pos not in seen, 'invalid LSDA action link')
        seen.add(pos)
        value, link = sleb(data, pos, limit)
        step, after = sleb(data, link, limit)
        filters.append((value, after))
        if not step:
            return filters
        pos = link + step


def parse_lsda(data, pos, limit, name_of):
    """Decode one exception table. name_of(field offset, raw value) names a type entry."""
    start = pos
    require(pos + 3 <= limit and data[pos] == OMIT, 'LSDA landing pad base encoding')
    ttype = data[pos + 1]
    require(ttype in (OMIT, INDIRECT_PCREL_SDATA4), f'LSDA type encoding {ttype:#x}')
    pos, base = pos + 2, None
    if ttype != OMIT:
        delta, pos = uleb(data, pos, limit)
        base = pos + delta
        require(base <= limit, 'LSDA type base')
    require(data[pos] == 1, 'LSDA call-site encoding')
    length, pos = uleb(data, pos + 1, limit)
    table = pos + length
    require(table <= (limit if base is None else base), 'LSDA call-site table')
    sites, filters, reach = [], {}, table
    while pos < table:
        row = []
        for _ in range(4):
            value, pos = uleb(data, pos, table)
            row.append(value)
        sites.append(tuple(row))
        if row[3]:
            require(base is not None, 'LSDA action without type table')
            chain = action_chain(data, table, base, row[3])
            filters[row[3]] = tuple(value for value, _ in chain)
            reach = max([reach] + [after for _, after in chain])
    used = {f for seq in filters.values() for f in seq}
    count, end = max(used | {0}), table if base is None else base
    if base is not None:
        # GCC keeps the action records of a function in the table of its .cold part even if no call site there
        # uses them. Their type entries are still link-time fields: walk all records up to the type entries.
        pos, most = table, count
        try:
            while pos + 4 * most < base:
                value, pos = sleb(data, pos, base)
                _, pos = sleb(data, pos, base)
                most = max(most, value)
        except ValueError:
            pos = None
        if pos is not None and pos + 4 * most == base:
            count = most
    types = []
    for index in range(1, count + 1):
        field = base - 4 * index
        require(field >= reach, 'LSDA type entry overlaps the action table')
        types.append((field - start, name_of(field, sdata4(data, field, base)[0])))
    if used and min(used) < 0:  # Exception specifications: zero-terminated ULEB lists after the base.
        for value in (f for f in used if f < 0):
            pos, item = base - value - 1, 1
            while item:
                item, pos = uleb(data, pos, limit)
            end = max(end, pos)
    raw = bytearray(data[start:end])
    for field, _ in types:
        raw[field:field + 4] = bytes(4)
    return {'raw': bytes(raw), 'types': tuple(name for _, name in types), 'sites': sites, 'filters': filters}


def record(begin, length, program, cie, personality, lsda):
    return {'start': begin, 'range': length, 'cfa': program, 'cie': cie, 'personality': personality,
            'lsda': lsda and lsda['raw'], 'types': lsda and lsda['types'], 'sites': lsda and lsda['sites'],
            'filters': lsda and lsda['filters']}


def blank_personality(blob, augmentation):
    """CIE record with its link-time personality pointer zeroed, and the pointer field's offset."""
    if 'P' not in augmentation:
        return blob, None
    require(augmentation == 'zPLR', 'CIE augmentation order')
    at = 9 + len(augmentation) + 1 + 4 + 1  # header, version, string, three alignments/registers, length, encoding
    require(blob[at - 1] == INDIRECT_PCREL_SDATA4, 'CIE personality encoding')
    return blob[:at] + bytes(4) + blob[at + 4:], at


_MISSING = object()


def _require_fields(obj, *names):
    # A field deleted after construction used to crash the read
    # path with a raw AttributeError instead of a clean refusal.
    # Preflight before reading.
    for name in names:
        if getattr(obj, name, _MISSING) is _MISSING:
            raise ValueError("state is missing field %r" % name)


class Image:
    """Linked ELF: the node, or a probe linked with symbols."""

    def __init__(self, data, names=None):
        self.data, self.names = data, dict(names or {})
        secs = sections(data)
        # The dict below takes one section per name, so a duplicate
        # would silently decide which bytes every lookup reads -- and
        # would hide the duplicate from eh_frame_records' own guard.
        # Refuse the ambiguity for every name this class looks up.
        for name in ('.eh_frame', '.text', '.gcc_except_table', '.symtab',
                     '.strtab', '.dynsym', '.dynstr', '.rela.dyn'):
            require(sum(s['name'] == name for s in secs) <= 1, f'duplicate section: {name}')
        self.secs = {s['name']: s for s in secs}
        self.cies, fdes = eh_frame_records(data, list(self.secs.values()))
        self.fdes = {f['start']: f for f in fdes}
        require(len(self.fdes) == len(fdes), 'one FDE per start')
        self.symbols = {}
        if '.symtab' in self.secs:
            for name, kind, value in self._symtab('.symtab', '.strtab'):
                if value and kind in (1, 2):
                    self.names.setdefault(value, name)
                    self.symbols[name] = value
        dynamic = [name for name, _, _ in self._symtab('.dynsym', '.dynstr')] if '.dynsym' in self.secs else []
        self.slots = {}
        if '.rela.dyn' in self.secs:
            s = self.secs['.rela.dyn']
            require(s['size'] % 24 == 0, '.rela.dyn size is not a multiple of 24')
            for at, info, add in struct.iter_unpack('<QQq', data[s['offset']:s['offset'] + s['size']]):
                kind = info & 0xffffffff
                if kind == R_RELATIVE:
                    name = _get_strict(self.names, add, f'{add:#x}')
                elif kind == R_64 and not add:
                    require(info >> 32 < len(dynamic),
                            f'relocation symbol index outside .dynsym: {info >> 32}')
                    name = dynamic[info >> 32]
                else:
                    continue
                # One slot, one name: a second credited relocation for
                # the same slot would silently rename the personality
                # or type entry the slot resolves.
                require(at not in self.slots, f'duplicate relocation slot: {at:#x}')
                self.slots[at] = name
        self._frames = {}

    def _symtab(self, table, strings):
        _require_fields(self, "data", "secs")
        # Names live in the linked string table and nowhere else:
        # elf_index.sections bounds section names the same way, so a
        # name offset past the table (or unterminated inside it) must
        # not borrow bytes from whatever section follows in the file.
        require(strings in self.secs, f'{table} without {strings}')
        s, t = self.secs[table], self.secs[strings]
        require(s['size'] % 24 == 0, f'{table} size is not a multiple of 24')
        names = self.data[t['offset']:t['offset'] + t['size']]
        for pos in range(s['offset'], s['offset'] + s['size'], 24):
            name, info, _, _, value, _ = struct.unpack_from('<IBBHQQ', self.data, pos)
            require(name < len(names), f'{table} name offset outside {strings}')
            end = names.find(b'\0', name)
            require(end >= 0, f'{table} name is unterminated in {strings}')
            try:
                text = names[name:end].decode()
            except UnicodeDecodeError:
                raise ValueError(f'{table} name is not valid UTF-8')
            yield text, info & 15, value

    def _offset(self, name, va):
        _require_fields(self, "secs")
        s = self.secs[name]
        require(s['address'] <= va < s['address'] + s['size'], f'{va:#x} outside {name}')
        return s['offset'] + va - s['address']

    def body(self, start, size):
        _require_fields(self, "data", "secs")
        at = self._offset('.text', start)
        return self.data[at:at + size]

    def _record_bytes(self, va):
        _require_fields(self, "data", "secs")
        at = self._offset('.eh_frame', va)
        return self.data[at:at + 4 + struct.unpack_from('<I', self.data, at)[0]]

    def frame(self, start):
        _require_fields(self, "_frames")
        if start in self._frames:
            return self._frames[start]
        _require_fields(self, "data", "secs", "cies", "fdes", "slots")
        fde, lsda = self.fdes[start], None
        cie = self.cies[fde['cie']]
        blob, _ = blank_personality(self._record_bytes(fde['cie']), cie['augmentation'])
        if fde['lsda'] is not None:
            s = self.secs['.gcc_except_table']
            shift = s['address'] - s['offset']

            def name_of(field, raw):
                if not raw:
                    return None
                require(field + shift + raw in self.slots,
                        f'LSDA type slot has no relocation: {field + shift + raw:#x}')
                return self.slots[field + shift + raw]
            lsda = parse_lsda(self.data, self._offset('.gcc_except_table', fde['lsda']),
                              s['offset'] + s['size'], name_of)
        slot = cie['personality_slot']
        if slot:
            require(slot in self.slots, f'personality slot has no relocation: {slot:#x}')
        out = record(start, fde['end'] - start, self._record_bytes(fde['fde'])[16:], blob,
                     plain(self.slots[slot]) if slot else None, lsda)
        # The augmentation data of the FDE holds the LSDA pointer; it is compared through its table.
        out['cfa'] = strip_lsda(out['cfa'], cie['lsda_encoding'])
        out.update(fde=fde['fde'], lsda_va=fde['lsda'], cie_va=fde['cie'])
        self._frames[start] = out
        return out


def strip_lsda(tail, encoding):
    """FDE bytes after the range: augmentation length, LSDA pointer (zeroed), program with padding."""
    if encoding is None:
        require(tail[0] == 0, 'FDE augmentation data')
        return tail
    require(tail[0] == 4, 'FDE augmentation data')
    return tail[:1] + bytes(4) + tail[5:]


class Object:
    """Relocatable ELF: functions with their relocations and unwind records."""

    def __init__(self, data):
        require(data[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<HH', data, 16) == (1, 62),
                'x86-64 relocatable object')
        self.data = data
        shoff = struct.unpack_from('<Q', data, 40)[0]
        count, names = struct.unpack_from('<HH', data, 60)
        # The section header table is read by index below, so its
        # extent and the string-table index must be inside the file
        # before any header is trusted.
        require(shoff + 64 <= len(data), 'section header table outside the file')
        first = struct.unpack_from('<IIQQQQIIQQ', data, shoff)
        count, names = count or first[5], first[6] if names == 0xffff else names
        require(shoff + 64 * count <= len(data), 'section header table outside the file')
        require(names < count, 'section name string table index outside the section table')
        self.sh = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64 * i) for i in range(count)]
        for s in self.sh:
            # SHT_NOBITS occupies no file bytes; every other section's
            # bytes must be present, or reads silently truncate.
            require(s[1] == 8 or s[4] + s[5] <= len(data), 'section bytes outside the file')
        self._shstrtab = self.section(names)
        self.rela = {}
        for s in self.sh:
            if s[1] == 4:
                require(s[7] < count, 'relocation section target outside the section table')
                # One relocation section per target: a second one
                # would silently replace the first one's fields.
                require(s[7] not in self.rela, f'duplicate relocation section for section {s[7]}')
                self.rela[s[7]] = s
        wide = [s for s in self.sh if s[1] == 18]
        require(len(wide) <= 1, 'duplicate SHT_SYMTAB_SHNDX section')
        tables = [s for s in self.sh if s[1] == 2]
        require(len(tables) <= 1, 'duplicate symbol table')
        self.syms, table = [], tables[0] if tables else None
        self._strtab = b''
        if table:
            require(table[6] < count and self.sh[table[6]][1] == 3,
                    'symbol table string table is not a string table section')
            require(table[5] % 24 == 0, 'symbol table size is not a multiple of 24')
            self._strtab = self.section(table[6])
            for i in range(table[5] // 24):
                name, info, _, shndx, value, size = struct.unpack_from('<IBBHQQ', data, table[4] + 24 * i)
                # Names live in the linked string table and nowhere
                # else, as on the linked side (Image._symtab).
                require(name < len(self._strtab), 'symbol name offset outside .strtab')
                if shndx == 0xffff:
                    require(bool(wide), 'symbol section index needs a SHT_SYMTAB_SHNDX section')
                    require(4 * i + 4 <= wide[0][5], 'SHT_SYMTAB_SHNDX entry outside its section')
                    shndx = struct.unpack_from('<I', data, wide[0][4] + 4 * i)[0]
                self.syms.append((name, info & 15, shndx, value, size))
        self._rel, self._sites = {}, None

    @staticmethod
    def _string(table, offset, what):
        require(offset < len(table) or (offset == 0 and not table), f'{what} name offset outside its string table')
        end = table.find(b'\0', offset)
        require(end >= 0, f'{what} name is unterminated in its string table')
        try:
            return table[offset:end].decode()
        except UnicodeDecodeError:
            raise ValueError(f'{what} name is not valid UTF-8')

    def text(self, offset):
        return self._string(self._strtab, offset, 'symbol')

    def section_name(self, i):
        require(i < len(self.sh), 'section index outside the section table')
        return self._string(self._shstrtab, self.sh[i][0], 'section')

    def section(self, i):
        return self.data[self.sh[i][4]:self.sh[i][4] + self.sh[i][5]] if self.sh[i][1] != 8 else b''

    def relocations(self, i):
        """Offset to (kind, symbol index, addend). A field has one relocation in compiled code."""
        if i not in self._rel:
            s, out = _get_strict(self.rela, i), {}
            if s:
                require(s[5] % 24 == 0, 'relocation section size is not a multiple of 24')
                for at, info, add in struct.iter_unpack('<QQq', self.data[s[4]:s[4] + s[5]]):
                    # A field has one relocation in compiled code; a
                    # second one would silently decide which symbol
                    # the field names.
                    require(at not in out, f'duplicate relocation for field at {at:#x}')
                    out[at] = (info & 0xffffffff, info >> 32, add)
            self._rel[i] = out
        return self._rel[i]

    def place(self, rel):
        """Section and offset a pcrel32 relocation to local data refers to."""
        kind, sym, add = rel
        require(kind == R_PC32, 'pcrel32 relocation')
        require(sym < len(self.syms), f'relocation symbol index outside .symtab: {sym}')
        _, _, shndx, value, _ = self.syms[sym]
        require(value + add >= 0, 'relocation target before its section')
        return shndx, value + add

    def functions(self):
        """(names, section, offset, size) of every function; names at one place are aliases."""
        found = defaultdict(list)
        for name, kind, shndx, value, size in self.syms:
            if kind == 2 and size and 0 < shndx < len(self.sh):
                found[shndx, value, size].append(name)
        for (shndx, value, size), names in sorted(found.items()):
            yield [self.text(n) for n in names], shndx, value, size

    def body(self, shndx, offset, size):
        """Code bytes and the sorted (offset, width) of their relocation fields.

        A field the linker may relax also covers the instruction bytes it may rewrite; relaxed() checks those.
        """
        fields = []
        for at, (kind, _, _) in self.relocations(shndx).items():
            if offset <= at < offset + size:
                before, after = _get_strict(RELAXABLE, kind, (0, 0))
                start = max(at - offset - before, 0)
                fields.append((start, at - offset + (8 if kind in WIDE else 4) + after - start))
        at = self.sh[shndx][4] + offset
        return self.data[at:at + size], tuple(sorted(fields))

    def relaxed(self, shndx, offset, body, target):
        """Whether every relaxable field is unchanged or rewritten as the x86-64 psABI allows."""
        for at, (kind, _, _) in self.relocations(shndx).items():
            if kind in RELAXABLE and offset <= at < offset + len(body):
                at -= offset
                lo, hi = max(at - RELAXABLE[kind][0], 0), min(at + 4 + RELAXABLE[kind][1], len(body), len(target))
                # Bytes outside the relocation fields: unchanged, or rewritten as the relaxation allows.
                kept = set(range(lo, hi)) - set(range(at, at + 4)) - set(range(at + 8, at + 12) if kind == 19 else ())
                if all(body[i] == target[i] for i in kept):
                    continue
                for name in RELAXATIONS_BY_KIND[kind]:
                    rewritten = relaxation_bytes(body, target, at, kind, name)
                    if rewritten and all(body[i] == target[i] for i in kept - rewritten):
                        break
                else:
                    return False
        return True

    def _index(self):
        self._sites = {}
        for i, s in enumerate(self.sh):
            if self.section_name(i) != '.eh_frame' or not s[5]:
                continue
            data, rels, pos, cies = self.section(i), self.relocations(i), 0, {}
            while pos < len(data):
                require(pos + 4 <= len(data), 'truncated .eh_frame record')
                length = struct.unpack_from('<I', data, pos)[0]
                if not length:
                    break
                end = pos + 4 + length
                # A record that claims bytes past the section is not
                # a record of this object, however plausible its
                # first bytes look.
                require(pos + 8 <= end <= len(data), '.eh_frame record outside .eh_frame')
                back = struct.unpack_from('<I', data, pos + 4)[0]
                if not back:
                    cies[pos] = (data[pos:end], parse_cie(data, pos, pos + 8, end, 0, 0))
                else:
                    require(pos + 8 in rels, 'FDE initial_location has no relocation')
                    require(pos + 4 - back in cies, 'FDE CIE pointer does not name a CIE')
                    place = self.place(rels[pos + 8])
                    # One FDE per function place: a second one would
                    # silently replace the record compared.
                    require(place not in self._sites, f'duplicate FDE for section {place[0]} offset {place[1]:#x}')
                    self._sites[place] = (i, pos, end, cies[pos + 4 - back], pos + 4 - back)
                pos = end

    def frame_places(self):
        """(section, offset) of every function with an FDE, in .eh_frame order."""
        if self._sites is None:
            self._index()
        return self._sites.keys()

    def frame(self, shndx, offset):
        """Unwind record of the function at a section offset, or None if it has none."""
        if (shndx, offset) not in self.frame_places():
            return None
        i, pos, end, (cie_blob, cie), cie_at = self._sites[shndx, offset]
        data, rels = self.section(i), self.relocations(i)
        blob, field = blank_personality(cie_blob, cie['augmentation'])
        personality = None
        if field is not None:
            require(cie_at + field in rels, 'CIE personality field has no relocation')
            personality = plain(self.symbol(rels[cie_at + field][1]))
        lsda = None
        if cie['lsda_encoding'] is not None and pos + 17 in rels:
            require(cie['lsda_encoding'] == PCREL_SDATA4, 'LSDA pointer encoding')
            table, at = self.place(rels[pos + 17])
            names = self.relocations(table)

            def name_of(where, raw):
                if where in names:
                    return plain(self.symbol(names[where][1]))
                require(raw == 0, 'LSDA type entry without relocation')
                return None
            blob2 = self.section(table)
            lsda = parse_lsda(blob2, at, len(blob2), name_of)
        out = record(None, struct.unpack_from('<I', data, pos + 12)[0],
                     strip_lsda(data[pos + 16:end], cie['lsda_encoding']), blob, personality, lsda)
        return out

    def symbol(self, index):
        require(index < len(self.syms), f'symbol index outside .symtab: {index}')
        name, _, shndx, value, _ = self.syms[index]
        if self.text(name):
            return self.text(name)
        hits = [n for n, kind, sec, at, _ in self.syms if (sec, at) == (shndx, value) and kind != 3 and self.text(n)]
        if hits:
            return self.text(hits[0])
        require(shndx < len(self.sh), 'symbol section index outside the section table')
        return self.section_name(shndx).split('.data.')[-1]


def differences(compiled, target):
    """Names of the unequal fields, in record order."""
    return [f for f in FIELDS if compiled[f] != target[f]]


# Operands of the call frame instructions below 0x40: u ULEB128, s SLEB128, b block, digits fixed size.
CFA_OPERANDS = {0x00: '', 0x02: '1', 0x03: '2', 0x04: '4', 0x05: 'uu', 0x06: 'u', 0x07: 'u', 0x08: 'u',
                0x09: 'uu', 0x0a: '', 0x0b: '', 0x0c: 'uu', 0x0d: 'u', 0x0e: 'u', 0x0f: 'b', 0x10: 'ub',
                0x11: 'us', 0x12: 'us', 0x13: 's', 0x14: 'uu', 0x15: 'us', 0x16: 'ub', 0x2e: 'u'}


def program_end(tail):
    """Offset after the last instruction that is not DW_CFA_nop."""
    pos = last = 1 + tail[0]
    while pos < len(tail):
        op, pos = tail[pos], pos + 1
        require(op >= 0x40 or op in CFA_OPERANDS, f'call frame instruction {op:#x}')
        for kind in CFA_OPERANDS[op] if op < 0x40 else 'u' if op >> 6 == 2 else '':
            if kind.isdigit():
                pos += int(kind)
            else:
                value, pos = (sleb if kind == 's' else uleb)(tail, pos, len(tail))
                pos += value if kind == 'b' else 0
        require(pos <= len(tail), 'truncated call frame instruction')
        last = pos if op else last
    return last


def trimmed(tail):
    """FDE tail without the four extra DW_CFA_nop bytes that only the last FDE of an object has.

    The 16 bytes before the tail keep its length a multiple of four, so ordinary padding is at most
    three bytes and a fourth one belongs to the rounding to eight.
    """
    return tail[:-4] if tail[-4:] == bytes(4) and len(tail) - program_end(tail) >= 4 else tail


def cause(compiled, target):
    """One label for why two records differ, judged only from the records."""
    diff = differences(compiled, target)
    if not diff:
        return 'equal'
    if 'range' in diff:
        return 'range'
    if 'personality' in diff or 'cie' in diff:
        if compiled['personality'] and target['personality']:
            return 'other-personality'
        return 'compiled-has-no-table' if target['personality'] else 'target-has-no-table'
    if 'cfa' in diff and 'lsda' not in diff:
        return 'padding' if trimmed(compiled['cfa']) == trimmed(target['cfa']) else 'cfa-program'
    if compiled['lsda'] is None or target['lsda'] is None:
        return 'compiled-has-no-table' if target['lsda'] else 'target-has-no-table'
    if 'cfa' in diff:
        return 'cfa-and-table'
    a, b = compiled['sites'], target['sites']

    def spans(rows):
        return [(s, s + n) for s, n, _, _ in rows]

    def landing(rows):
        return sorted({p for _, _, p, _ in rows if p})

    if spans(a) != spans(b):
        return 'call-site-ranges' if landing(a) == landing(b) else 'landing-pads'
    if [r[2] for r in a] != [r[2] for r in b]:
        return 'landing-pads'
    return 'types' if compiled['lsda'] == target['lsda'] else 'actions'


def same_code(body, fields, target):
    """Equality of code outside the relocation fields."""
    if len(body) != len(target):
        return False
    last = 0
    for at, width in fields:
        if body[last:at] != target[last:at]:
            return False
        last = max(last, at + width)
    return body[last:] == target[last:]


def load_target():
    data = (ROOT / TARGET).read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA256, 'node #115 digest')
    return Image(data, TARGET_NAMES)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('compiled', type=Path)
    ap.add_argument('symbol', help='exact name, or a fragment that selects one function')
    ap.add_argument('address', type=lambda v: int(v, 16))
    args = ap.parse_args(argv)
    target, data = load_target(), args.compiled.read_bytes()
    require(args.address in target.fdes, 'no target FDE starts there')
    want = target.frame(args.address)
    if struct.unpack_from('<H', data, 16)[0] == 1:
        obj = Object(data)
        rows = list(obj.functions())
        hits = [r for r in rows if args.symbol in r[0]] or [r for r in rows if any(args.symbol in n for n in r[0])]
        require(len(hits) == 1, f'{len(hits)} compiled functions for {args.symbol}')
        names, shndx, offset, size = hits[0]
        have = obj.frame(shndx, offset)
        body, fields = obj.body(shndx, offset, size)
        code = target.body(args.address, want['range'])
        code = same_code(body, fields, code) and obj.relaxed(shndx, offset, body, code)
    else:
        image = Image(data)
        hits = [n for n in image.symbols if n == args.symbol] or [n for n in image.symbols if args.symbol in n]
        require(len(hits) == 1, f'{len(hits)} linked functions for {args.symbol}')
        names, start = hits, image.symbols[hits[0]]
        have, code = image.frame(start), None  # Operand fields of a linked body are not known here.
    require(bool(have), 'compiled function has no unwind record')
    print('symbol', names[0])
    print('code outside relocation fields', _get_strict({None: 'not checked (linked image)'}, code, code))
    diff = differences(have, want)
    for field in FIELDS:
        show = have[field].hex() if isinstance(have[field], bytes) else have[field]
        other = want[field].hex() if isinstance(want[field], bytes) else want[field]
        print(field, f'differs\n  compiled {show}\n  target   {other}' if field in diff else 'equal')
    print('result', cause(have, want))
    return int(bool(diff) or code is False)


if __name__ == '__main__':
    sys.exit(main())
