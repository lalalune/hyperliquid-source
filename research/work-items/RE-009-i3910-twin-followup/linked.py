"""Independent post-link check. Read the compiler's ET_DYN file as data only."""
import bisect
import hashlib
import io
import struct

import refs

require = refs.require


def digest(code, offsets):
    return hashlib.sha256(refs.raw_equal.closure.masked(code, [(i, 4) for i in offsets])).hexdigest()


class Link:
    def __init__(self, path):
        from elftools.elf.elffile import ELFFile
        data = path.read_bytes()
        print('ELF', path.parent.name, len(data), hashlib.sha256(data).hexdigest())
        elf = ELFFile(io.BytesIO(data))
        require(elf['e_machine'] == 'EM_X86_64' and elf['e_type'] == 'ET_DYN', 'expected x86-64 PIE')
        text = elf.get_section_by_name('.text')
        self.base, self.code = text['sh_addr'], text.data()
        self.funcs = {}
        self.symbols = elf.get_section_by_name('.symtab')
        for sym in self.symbols.iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                key = (refs.plain(sym.name), sym['st_size'])
                self.funcs.setdefault(sym['st_value'], set()).add(key)
        rel = elf.get_section_by_name('.rela.text')
        require(elf.get_section(rel['sh_info']).name == '.text' and rel['sh_entsize'] == 24, 'emit-relocs')
        self.rels = {at: (info & 0xffffffff, add, info >> 32) for at, info, add in struct.iter_unpack('<QQq', rel.data())}
        self.offsets = sorted(self.rels)
        self.got = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                    if r['r_info_type'] == 8}  # R_X86_64_RELATIVE
        self.plt = {}
        sec = elf.get_section_by_name('.plt')
        imports = elf.get_section_by_name('.rela.plt')
        dyn = elf.get_section(imports['sh_link'])
        slots = {r['r_offset']: dyn.get_symbol(r['r_info_sym']).name for r in imports.iter_relocations()
                 if r['r_info_type'] == 7}  # R_X86_64_JUMP_SLOT
        raw = sec.data()
        for k in range(16, len(raw), 16):
            if raw[k:k + 2] == b'\xff\x25':
                start = sec['sh_addr'] + k
                address = start + 6 + struct.unpack_from('<i', raw, k + 2)[0]
                if address in slots:
                    self.plt[start] = slots[address]

    def fingerprint(self, start, size):
        i = start - self.base
        require(0 <= i and i + size <= len(self.code), 'linked text range')
        left = bisect.bisect_left(self.offsets, start)
        right = bisect.bisect_left(self.offsets, start + size)
        fields = [k - start for k in self.offsets[left:right]]
        require(all(self.rels[start + k][0] in refs.placer.KINDS and k + 4 <= size for k in fields),
                'linked relocation kind')
        return dict(size=size, fields=fields, sha256=digest(self.code[i:i + size], fields))

    def edge(self, start, off, kind):
        pc = start + off
        actual, addend, index = self.rels[pc]
        require(actual == kind, 'linked operand type')
        sym = self.symbols.get_symbol(index)
        raw = pc + 4 + struct.unpack_from('<i', self.code, pc - self.base)[0]
        if kind == refs.placer.GOTPCREL:
            raw = self.got[raw]
        else:
            require(kind == refs.placer.PLT32, 'unexpected caller operand')
        if sym['st_shndx'] == 'SHN_UNDEF':
            require(self.plt[raw] == sym.name and addend == -4, 'linked import operand')
        else:
            # lld may convert a local definition to .text + a section-relative addend.
            require(sym['st_value'] + addend + 4 == raw, 'linked symbol and displacement')
        return raw

    def match(self, row):
        """One complete caller and all its *actual* linked immediate destinations."""
        found = [at for at, names in self.funcs.items() if (row['symbol'], row['bytes']) in names]
        require(len(found) == 1, 'linked typed root')
        start = found[0]
        code = self.fingerprint(start, row['bytes'])
        require(code['fields'] == [f['offset'] for f in row['fields']] and code['sha256'] == row['sha256'],
                'linked caller')
        edges = {}
        for f in row['fields']:
            require(f['delta'] == 0, 'unexpected caller delta')
            to = self.edge(start, f['offset'], f['kind'])
            ref = f['compiled']
            if 'function' in ref:
                require((ref['function'], ref['size']) in self.funcs[to], 'linked function')
                fp = self.fingerprint(to, ref['size'])
                require(all(ref[k] == fp[k] for k in fp), 'linked callee offsets or bytes')
            elif ref['undefined'] == '_Unwind_Resume':
                require(self.plt.get(to) == '_Unwind_Resume', 'unwind PLT slot')
            else:
                require(ref['undefined'] == '_rjem_sdallocx' and
                        any(n == '_rjem_sdallocx' for n, _ in self.funcs[to]), 'allocator')
            edges[f['offset']] = to
        require(edges[60] == edges[112] and edges[85] == edges[135], 'normal / unwind destinations')
        print('LINK', row['start'], hex(start), ' '.join(f'{k}={v:#x}' for k, v in edges.items()))
        return edges[60]

    def deeper(self, writer):
        """A diagnostic only. Limit this to six direct local calls from the 360-byte writer."""
        children = []
        for k in (27, 35, 52, 80, 284, 336):
            to = self.edge(writer, k, refs.placer.PLT32)
            require(len(self.funcs[to]) == 1, 'ambiguous child')
            name, size = next(iter(self.funcs[to]))
            children.append(dict(offset=k, function=name, **self.fingerprint(to, size)))
        return children


def extract(path, records, test=False):
    link = Link(path)
    writer = {link.match(row) for row in records}
    require(len(writer) == 1, 'both monomorphizations must share the same compiled writer')
    body = writer.pop()
    children = link.deeper(body)
    if test:
        row = records[0]
        root = next(at for at, names in link.funcs.items() if (row['symbol'], row['bytes']) in names)
        code = link.code
        # Damage the in-memory copy only. The executable remains untouched.
        for at in (root, root + 60, root + 112, body):
            i = at - link.base
            link.code = code[:i] + bytes([code[i] ^ 1]) + code[i + 1:]
            try:
                link.match(row)
            except (KeyError, ValueError, AssertionError):
                pass
            else:
                raise ValueError('post-link corruption was accepted')
            finally:
                link.code = code
        print('PASS 4 linked controls, caller opcode, both writer displacements, writer opcode')
    return children


def diagnostic(target, records, children):
    require([r['offset'] for r in children] == [27, 35, 52, 80, 284, 336], 'writer children')
    for writer in sorted({int(r['fields'][2]['to'], 16) for r in records}):
        results = []
        for entry in children:
            k = entry['offset']
            to, sym = target.destination(writer, k, refs.placer.PLT32, 0)
            require(sym is None and to in target.elf.fdes, 'local child')
            size = target.elf.fdes[to]['end'] - to
            same = size == entry['size'] and digest(target.read(to, size), entry['fields']) == entry['sha256']
            results.append((k, hex(to), entry['size'], size, same))
        require([k for k, _, _, _, same in results if same] == [80, 284, 336],
                'second-hop diagnostic changed')
        print('LIMIT', hex(writer), '(offset, #115 address, compiler bytes, #115 bytes, masked equality)', results)
