"""Read the fresh Linux objects. This step has no ELF capture or registry input."""
import hashlib
import io
import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile


def require(value, context):
    if not value:
        raise ValueError(context)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Object:
    def __init__(self, path):
        raw = path.read_bytes()
        self.digest = sha(raw)
        self.elf = ELFFile(io.BytesIO(raw))
        require(self.elf['e_type'] == 'ET_REL' and self.elf['e_machine'] == 'EM_X86_64', path)
        self.sections = list(self.elf.iter_sections())
        self.symbols = self.elf.get_section_by_name('.symtab')
        self.relas = {s['sh_info']: s for s in self.sections if s['sh_type'] == 'SHT_RELA'}

    def entries(self, index):
        if index in self.relas:
            for r in self.relas[index].iter_relocations():
                sym = self.symbols.get_symbol(r['r_info_sym'])
                n = sym['st_shndx']
                target = self.sections[n] if type(n) == int else None
                yield (r['r_offset'], r['r_info_type'], sym.name or target.name,
                       sym['st_value'] + r['r_addend'], target)


OBJECTS = ('env status format cache_key c db_impl db_impl_open column_family '
           'options db_options cf_options block_based_table_factory').split()
TABLES = ('kInfoLogLevelNames', 'rocksdbL4msgsE', 'kHostnameForDbHostIdE',
          '30CreateUniqueForProcessLifetimeEvE7counter', 'kPersistentCacheMarker')
VTABLES = ('_ZTVN7rocksdb22ColumnFamilyHandleImplE', '_ZTVN7rocksdb22BlockBasedTableFactoryE',
           '_ZTVN7rocksdb28ConfigurableMutableCFOptionsE', '_ZTVN7rocksdb21ConfigurableCFOptionsE',
           '_ZTVN7rocksdb21MutableDBConfigurableE', '_ZTVN7rocksdb21DBOptionsConfigurableE',
           '_ZTVSt15_Sp_counted_ptrIPN7rocksdb12TableFactoryELN9__gnu_cxx12_Lock_policyE2EE')
LABELS = ('kDefaultColumnFamilyName', 'kPersistentStatsColumnFamilyName', 'options_type_infoE',
          'block_based_table_type_infoE')


def native(directory):
    tables, vtables, bss, code, hashes = {}, {}, {}, {}, {}
    for unit in OBJECTS:
        obj = Object(directory / (unit + '.o'))
        hashes[unit] = obj.digest
        for sym in obj.symbols.iter_symbols():
            n, symbol = sym['st_shndx'], sym.name
            if type(n) != int or not symbol:
                continue
            s = obj.sections[n]
            name = s.name
            if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size'] == s['sh_size']:
                if (symbol.startswith('_GLOBAL__sub_I_') or 'static_initialization_and_destruction' in symbol
                        or any(key in symbol for key in (
                            'rocksdb_options_create', 'rocksdb_options_set_', 'rocksdb_block_based_options_',
                            'rocksdb_open', '9DBOptionsC2E', '19ColumnFamilyOptionsC2E',
                            '7rocksdb2DB4OpenE', '7rocksdb6DBImpl4OpenE', '6Logger4LogvE',
                            '6Status8ToString', 'CreateUniqueForProcessLifetime', 'ReifyDbHostIdProperty',
                            'BlockBasedTableFactory15ValidateOptions', 'NewBlockBasedTableFactory',
                            'BlockBasedTableFactoryC2E', 'ColumnFamilyHandleImplC2E',
                            'DBOptionsAsConfigurable', 'CFOptionsAsConfigurable',
                            'ConfigurableCFOptionsC2E', 'DBOptionsConfigurableC2E'))):
                    if symbol.startswith(('rocksdb_options_set_', 'rocksdb_block_based_options_')) and not (
                            symbol.endswith(('block_size', 'block_cache', 'write_buffer_size',
                                             'create_if_missing', 'block_based_table_factory', '_create'))):
                        continue
                    if '.unlikely.' in name:
                        continue
                    code[unit + '/' + name] = sha(s.data())
                continue
            if sym['st_info']['type'] != 'STT_OBJECT':
                continue
            desc = dict(unit=unit, section=name, size=s['sh_size'], alignment=s['sh_addralign'])
            if name.startswith('.bss.') and any(x in symbol for x in LABELS):
                require(s['sh_type'] == 'SHT_NOBITS' and sym['st_size'] == s['sh_size'], symbol)
                bss[symbol] = desc
            if not (symbol.endswith(TABLES) or symbol in VTABLES):
                continue
            require(sym['st_value'] == 0 and sym['st_size'] == s['sh_size'], symbol)
            if symbol in VTABLES:
                refs = [[at, kind, to, pos] for at, kind, to, pos, _ in obj.entries(n)]
                item = dict(sha256=sha(s.data()), entries=refs, **desc)
                if symbol in vtables:
                    require(refs == vtables[symbol]['entries'], symbol)
                else:
                    vtables[symbol] = item
                continue
            refs = []
            for at, kind, to, pos, dest in obj.entries(n):
                require(kind == 1 and dest['sh_flags'] & 0x30 == 0x30
                        and dest['sh_entsize'] == 1 and dest['sh_addralign'] in (1, 8), symbol)
                data = dest.data()
                require(pos == 0 or data[pos - 1] == 0, 'not at a string boundary')
                end = data.index(b'\0', pos) + 1
                refs.append(dict(offset=at, kind=kind, target=dest.name, position=pos,
                                 alignment=dest['sh_addralign'], literal=data[pos:end].hex()))
            require(symbol not in tables, symbol)
            tables[symbol] = dict(data=s.data().hex(), entries=refs, **desc)
    require(len(tables) == 5 and len(vtables) == 7 and len(bss) == 11, list(bss))
    return dict(tables=tables, vtables=vtables, bss=bss, code=code, object_hashes=hashes)


def rust(path):
    obj = Object(path)
    sections = {}
    for n, s in enumerate(obj.sections):
        if ((s.name.startswith('.text.') and any(x in s.name for x in (
                'drop_in_place$LT$rocksdb..Error', 'fmt..Debug$GT$3fmt', '.text.check_open')))
                or (s.name.startswith('.data.rel.ro.') and s['sh_size'] == 32)
                or s.name.startswith('.rodata..Lanon.')):
            refs = [[at, kind, dest.name if dest else label, pos]
                    for at, kind, label, pos, dest in obj.entries(n)]
            sections[s.name] = dict(data=s.data().hex(), entries=refs)
    require(len(sections) == 9, list(sections))
    return dict(sha256=obj.digest, sections=sections)


def collect(directory):
    obj = Object(directory / 'layout.o')
    layout = obj.elf.get_section_by_name('.rodata.offsets').data()
    fields = ('string_bytes cf_options_bytes descriptor_bytes descriptor_align name options '
              'db_options_bytes options_bytes create_if_missing db_host_id write_buffer_size '
              'table_factory block_options_bytes block_cache block_size persist_stats_to_disk').split()
    return dict(native=native(directory), layout=dict(zip(fields, struct.unpack('<16Q', layout))),
                declaration_sha256=sha((directory / 'declaration.rs').read_bytes()),
                baseline=rust(directory / 'check_open.o'), thin=rust(directory / 'thin.o'))


if __name__ == '__main__':
    print(json.dumps(collect(Path(sys.argv[1])), indent=2, sort_keys=True))
