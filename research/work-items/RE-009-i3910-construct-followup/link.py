"""Read one Rust PIE as data and verify its actual RPC constructor edges."""
from collections import defaultdict
import hashlib
import struct


def require(condition, what):
    if not condition:
        raise ValueError(what)


def load(path, row, refs):
    from elftools.elf.elffile import ELFFile
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        require(elf['e_type'] == 'ET_DYN' and elf['e_machine'] == 'EM_X86_64', 'PIE')
        names = defaultdict(set)
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC' and sym['st_shndx'] != 'SHN_UNDEF':
                names[sym['st_value']].add((refs.plain(sym.name), sym['st_size']))
        segments = [(p['p_vaddr'], p['p_vaddr'] + p['p_filesz'], p.data())
                    for p in elf.iter_segments() if p['p_type'] == 'PT_LOAD']
        pointers = {}
        imports = {}
        for rel in elf.get_section_by_name('.rela.dyn').iter_relocations():
            if rel['r_info_type'] == 8:
                pointers[rel['r_offset']] = rel['r_addend']
            elif rel['r_info_type'] == 6:
                imports[rel['r_offset']] = elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name
        plt = elf.get_section_by_name('.plt')['sh_addr']
        for i, rel in enumerate(elf.get_section_by_name('.rela.plt').iter_relocations()):
            require(rel['r_info_type'] == 7, 'PLT type')
            imports[plt + 16 * (i + 1)] = elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name

    def read(va, length):
        data, = (data[va-lo:va-lo+length] for lo, hi, data in segments if lo <= va and va+length <= hi)
        return data

    def code(va, symbol, length, fields, expected):
        require((symbol, length) in names[va], (hex(va), symbol, length, names[va]))
        body = read(va, length)
        masked = refs.raw_equal.closure.masked(body, [(k, 4) for k in fields])
        require(hashlib.sha256(masked).hexdigest() == expected, 'linked body outside fields')
        return body

    index, = (va for va in names if (row['symbol'], row['bytes']) in names[va])
    body = code(index, row['symbol'], row['bytes'], [f['offset'] for f in row['fields']], row['sha256'])
    targets = []
    for f in row['fields']:
        off, comp = f['offset'], f['compiled']
        require(f['delta'] == 0, 'nonzero addend')
        address = index + off + 4 + struct.unpack_from('<i', body, off)[0]
        to = pointers.get(address, address)
        if 'function' in comp:
            code(to, comp['function'], comp['size'], comp['fields'], comp['sha256'])
        elif 'undefined' in comp:
            require(imports[to] == comp['undefined'], (hex(to), comp['undefined']))
        else:
            data = bytes.fromhex(comp['data'])
            require(not comp['pointers'] and read(to, len(data)) == data, 'literal')
        targets.append(to)
    require(targets[0] == targets[1], 'single compiler specialization')
    require(targets[7] == targets[10] and targets[8] == targets[9] and targets[7] != targets[8], 'release copies')
    print('PASS linked PIE, all 13 operands identified, both calls use one specialization')
    print('PIE SHA-256', hashlib.sha256(path.read_bytes()).hexdigest(), 'index', hex(index),
          'targets in field order', *map(hex, targets))
