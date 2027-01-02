"""MIT. Resolve the visitor's Serde Expected table from actual object relocations."""
import io
import re
import struct

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

TABLES = {0x1e94260: 0x6424e30, 0x1f92200: 0x6426f70}
FORMATTER = 0x29b02f0
TEXT = 0x602031
FIELD = 1222
SLOT = 21
LABEL = b'struct ParamsObject'
HEADER = struct.pack('<QQQQ', 0, 0, 1, 0)
METHOD = '_ZN46_$LT$T$u20$as$u20$serde_core..de..Expected$GT$3fmt17h'


def require(ok, reason):
    if not ok:
        raise AssertionError(reason)


def single(rows, why):
    rows = list(rows)
    require(len(rows) == 1, why)
    return rows[0]


def edge(elf, section, offset, kind, addend, *, whole=True):
    """Require the exact fixup and, for table/method, no other fixups."""
    rows = ((rs, rel) for rs in elf.iter_sections()
            if isinstance(rs, RelocationSection) and rs['sh_info'] == section
            for rel in rs.iter_relocations() if whole or rel['r_offset'] == offset)
    rs, rel = single(rows, 'unique ELF relocation')
    require(rs.is_RELA() and (rel['r_offset'], rel['r_info_type'], rel['r_addend'])
            == (offset, kind, addend), 'relocation coordinates')
    return elf.get_section(rs['sh_link']).get_symbol(rel['r_info_sym'])


def section_index(sym):
    require(sym['st_info']['type'] == 'STT_SECTION' and sym['st_value'] == 0
            and isinstance(sym['st_shndx'], int), 'section-start symbol')
    return sym['st_shndx']


def method_definitions(path, names):
    # Resolve the exact mangled reference, including the disambiguator, across
    # all saved codegen units of this build. A shared demangled name is ambiguous.
    out = {}
    for obj in sorted(path.glob('release/deps/*.rcgu.o')):
        with obj.open('rb') as f:
            elf = ELFFile(f)
            tab = elf.get_section_by_name('.symtab')
            for name in names:
                for sym in (tab.get_symbol_by_name(name) or []) if tab else []:
                    index = sym['st_shndx']
                    if index == 'SHN_UNDEF':
                        continue
                    code = elf.get_section(index)
                    require(name not in out and sym['st_info']['type'] == 'STT_FUNC'
                            and code.name == '.text.' + name and sym['st_value'] == 0
                            and sym['st_size'] == code['sh_size'] == 25, 'complete formatter')
                    label = elf.get_section(section_index(edge(elf, index, 14, 2, -4)))
                    require(label.name.startswith('.rodata..Lanon.'), 'formatter string section')
                    out[name] = dict(code=code.data().hex(), text=label.data().hex(),
                                     text_section=label.name, method=name)
    require(out.keys() == names, 'all referenced formatters defined exactly once')
    return out


def source_tables(path, elf, visitor, rel):
    symbol = edge(elf, visitor['st_shndx'], visitor['st_value'] + FIELD, 2, -4, whole=False)
    chosen = section_index(symbol)
    selected = elf.get_section(chosen).name
    match = re.fullmatch(r'(\.data\.rel\.ro\.\.Lanon\.[0-9a-f]{32}\.)(22|23)', selected)
    require(match and rel[SLOT] == dict(offset=FIELD, type=2, symbol=selected, addend=-4)
            and rel[19]['symbol'] == match[1] + '13', 'visitor PC32 reference and owner')
    other = match[1] + ('22' if match[2] == '23' else '23')
    sibling = single((n for n, sec in enumerate(elf.iter_sections()) if sec.name == other),
                     'unique sibling table')
    tables = []
    for index in (chosen, sibling):
        table = elf.get_section(index)
        method = edge(elf, index, 24, 1, 0)
        require(table.data() == HEADER and method['st_shndx'] == 'SHN_UNDEF'
                and re.fullmatch(re.escape(METHOD) + r'[0-9a-f]{16}E', method.name),
                '32-byte table and Expected::fmt reference')
        tables.append(dict(section=table.name, table=table.data().hex(), method=method.name))
    names = {t['method'] for t in tables}
    require(len(names) == 2, 'distinct Expected methods')
    definitions = method_definitions(path, names)
    for t in tables:
        t.update(definitions[t['method']])
    return tables


def target_chain(blob, fdes, read):
    elf = ELFFile(io.BytesIO(blob))
    dyn = elf.get_section_by_name('.rela.dyn')
    slots = {base: [] for base in TABLES.values()}
    for r in dyn.iter_relocations():
        offset = r['r_offset']
        for base in slots:
            if base <= offset < base + 32:
                slots[base].append((offset - base, r['r_info_type'], r['r_info_sym'], r['r_addend']))
    for base, relocations in slots.items():
        require(read(base, 32) == HEADER and relocations == [(24, 8, 0, FORMATTER)],
                'target table and R_X86_64_RELATIVE method')
    require(fdes[FORMATTER]['end'] == FORMATTER + 25, 'complete target formatter FDE')
    code = read(FORMATTER, 25)
    address = FORMATTER + 18 + struct.unpack_from('<i', code, 14)[0]
    require(code[11:14] == b'\x48\x8d\x35' and address == TEXT
            and read(address, len(LABEL)) == LABEL, 'target RIP-relative string')
    return code


def matches(table, code, text, target):
    # Apply the one actual PC32 in the compiled formatter at the target VA.
    linked = code[:14] + struct.pack('<i', TEXT - (FORMATTER + 18)) + code[18:]
    return (table == HEADER and code[14:18] == bytes(4) and linked == target
            and text == LABEL and code[18:23] == b'\xba' + struct.pack('<I', len(text)))


def validate(tables, target):
    def fields(t):
        return [bytes.fromhex(t[key]) for key in ('table', 'code', 'text')]

    chosen, other = map(fields, tables)
    require(matches(*chosen, target), 'resolved ParamsObject expectation')
    require(other[2] == b'struct Control' and not matches(*other, target),
            'real sibling substitution must fail')
    # Includes the entire method relocation field and the table's empty slot.
    for i, data in enumerate(chosen):
        for j in range(len(data)):
            changed = chosen.copy()
            changed[i] = data[:j] + bytes([data[j] ^ 1]) + data[j + 1:]
            require(not matches(*changed, target), 'corrupted table, formatter or literal')
