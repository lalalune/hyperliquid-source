"""Export the Rust guard's real post-ThinLTO ET_REL references. Never uses the node."""
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def only(values):
    item, = values
    return item


class Index:
    def __init__(self, folder):
        self.symbols = defaultdict(list)
        self.units, self.used = {}, {}
        self.ref, self.rows = {}, {}
        for path in sorted(folder.glob('*.rcgu.o')):
            f = ELFFile(BytesIO(path.read_bytes()))
            check(f['e_type'] == 'ET_REL' and f['e_machine'] == 'EM_X86_64', 'inspection type')
            for s in f.get_section_by_name('.symtab').iter_symbols():
                if s.name and isinstance(s['st_shndx'], int):
                    self.symbols[s.name].append((f, s))

    @staticmethod
    def relas(f, name):
        sec = f.get_section_by_name('.rela' + name)
        if sec is not None:
            table = f.get_section(sec['sh_link'])
            for r in sec.iter_relocations():
                s = table.get_symbol(r['r_info_sym'])
                label = s.name or f.get_section(s['st_shndx']).name
                yield r['r_offset'], r['r_info_type'], r['r_addend'], label, s

    def add(self, role, f, sym, offset=0, size=None):
        sec = f.get_section(sym['st_shndx'])
        pos = sym['st_value'] + offset
        if size is None:
            size = sym['st_size'] or sec['sh_size'] - pos
        check(0 <= pos < pos + size <= sec['sh_size'], 'bad symbol extent ' + role)
        body = sec.data()[pos:pos+size]
        name = sym.name or sec.name
        if sec.name.startswith('.text.'):
            funcs = [s for s in f.get_section_by_name('.symtab').iter_symbols()
                     if s['st_shndx'] == sym['st_shndx'] and s['st_info']['type'] == 'STT_FUNC'
                     and (s['st_value'], s['st_size']) == (pos, size)]
            check(funcs and size == sec['sh_size'], 'incomplete function ' + role)
            name = next((s.name for s in funcs if sec.name.endswith('.' + s.name)), funcs[0].name)
        self.used[role] = (f, sec)
        self.units.setdefault(f, len(self.units))
        self.ref[role] = {}
        fields = []
        for p, k, a, label, s in self.relas(f, sec.name):
            if pos <= p < pos + size:
                fields.append([p - pos, k, a, label])
                self.ref[role][p - pos] = (k, a, label, s)
        self.rows[role] = dict(unit=self.units[f], symbol=name, section=sec.name,
                               fields=sorted(fields), raw=body.hex())

    def follow(self, parent, at, role, token='', size=None):
        f = self.used[parent][0]
        k, a, label, s = self.ref[parent][at]
        check(token in label, 'missing relocation ' + token)
        if not isinstance(s['st_shndx'], int):
            f, s = only((unit, sym) for unit, sym in self.symbols[label]
                        if sym['st_info']['bind'] != 'STB_LOCAL')
        if k == 1:
            offset = a
        elif parent == 'debug_names':
            check(k == 2 and a == at, 'relative name table')
            offset = 0
        else:
            check(k in (2, 4, 9) and a == -4, 'unexpected PC displacement ' + role)
            offset = 0
        self.add(role, f, s, offset, size)

    def frame(self, role):
        f, sec = self.used[role]
        raw = f.get_section_by_name('.eh_frame').data()
        refs = {p: (k, a, label) for p, k, a, label, _ in self.relas(f, '.eh_frame')}
        at = only(p - 8 for p, val in refs.items() if val == (2, 0, sec.name))
        cie = at + 4 - struct.unpack_from('<I', raw, at+4)[0]

        def record(p):
            n = struct.unpack_from('<I', raw, p)[0] + 4
            check(4 < n <= len(raw)-p and p >= 0, 'unwind extent')
            return raw[p:p+n].hex()
        lsda = f.get_section_by_name('.gcc_except_table.' + self.rows[role]['symbol'])
        check(raw[at+16] == (4 if lsda else 0), 'augmentation')
        if lsda:
            check(refs[cie+19][0:2] == (2, 0) and 'rust_eh_personality' in refs[cie+19][2]
                  and refs[at+17] == (2, 0, lsda.name), 'unwind references')
            check(not list(self.relas(f, lsda.name)), 'LSDA pointers')
        self.rows[role].update(cie=record(cie), fde=record(at), lsda=lsda.data().hex() if lsda else '')

    def location(self, role):
        row = self.rows[role]
        n, line, column = struct.unpack('<QII', bytes.fromhex(row['raw'])[8:])
        self.follow(role, 0, role + '_file', size=n)
        filename = bytes.fromhex(self.rows[role + '_file']['raw']).decode()
        check(filename.endswith('.rs'), 'filename')
        row['location'] = [filename, line, column]


def collect(folder):
    c = Index(folder)
    entry = only(pair for name, lst in c.symbols.items() if '18check_db_home_core17h' in name for pair in lst)
    c.add('guard', *entry)
    for pos, role in [(0x33, 'config'), (0x4e, 'display'), (0x5a, 'writer'), (0x61, 'default'),
                      (0x89, 'borrowed'), (0x9c, 'custom'), (0x10e, 'exchange'),
                      (0x143, 'pattern'), (0x198, 'rpc'), (0x20f, 'fmt_error'),
                      (0x216, 'error_table'), (0x21d, 'string_loc'), (0x273, 'once_table'),
                      (0x27a, 'once_loc'), (0x2b3, 'debug'), (0x2bf, 'message'), (0x2c6, 'home_loc')]:
        c.follow('guard', pos, role)
    for parent, pos, role, token in [
        ('writer', 0, 'drop', 'String'), ('writer', 24, 'write_str', 'write_str'),
        ('writer', 32, 'write_char', 'write_char'), ('writer', 40, 'write_fmt', 'write_fmt'),
        ('write_str', 95, 'reserve', 'do_reserve_and_handle'), ('write_fmt', 9, 'writer_peer', ''),
        ('error_table', 24, 'error_debug', 'Debug'), ('once_table', 24, 'shim', ''),
        ('once_table', 32, 'closure', ''), ('config', 0, 'init', 'call_once'),
        ('reserve', 96, 'grow', 'finish_grow'), ('init', 0x1a, 'home_dir', 'home_dir'),
        ('init', 0x33, 'cham_dir', 'cham_dir'), ('init', 0xaa, 'read_conf', 'read_conf'),
        ('init', 0x7f, 'dir_template', ''), ('init', 0x114, 'config_template', ''),
        ('init', 0x11b, 'config_loc', ''), ('init', 0xfc, 'io_error', 'io..error'),
        ('error_debug', 14, 'error_text', ''), ('shim', 86, 'once_error_loc', ''),
        ('debug', 6, 'debug_sizes', ''), ('debug', 17, 'debug_names', '')]:
        c.follow(parent, pos, role, token)
    for i, n in enumerate(struct.unpack('<3Q', bytes.fromhex(c.rows['debug_sizes']['raw']))):
        c.follow('debug_names', 4*i, 'shard' + str(i), size=n)
    for role in ('string_loc', 'once_loc', 'home_loc', 'config_loc', 'once_error_loc'):
        c.location(role)
    for i, (p, k, a, s) in enumerate(c.rows['pattern']['fields']):
        if k == 2:
            if s not in [row['symbol'] for row in c.rows.values()]:
                role = 'pattern_loc_' + str(i)
                c.follow('pattern', p, role)
                c.location(role)
        if k == 4:
            c.follow('pattern', p, 'simd', 'simd_contains')
    for role in ('guard', 'pattern', 'init', 'write_char', 'write_str', 'drop', 'write_fmt'):
        c.frame(role)
    return c.rows


if __name__ == '__main__':
    print(json.dumps(collect(Path(sys.argv[1])), sort_keys=True, separators=(',', ':')))
