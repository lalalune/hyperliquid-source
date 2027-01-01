"""Read the original Rust object sections, with no input from the node."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name('RE-005-i3912-signature-rmp-callees')))
from signature_replay import need, sha

PACKETS = {'action': HERE.with_name('RE-005-i3912-multisig-rmp-serializers'),
           'tagged': HERE.with_name('RE-005-i3912-multisig-tagged-rmp')}
# Roles and byte intervals within the existing Rust compiler archives.
SOURCES = {'signature': ('action', 806, 389, 'Signature$GT$9serialize'),
           'tagged': ('tagged', 0, 467, 'MultiSigAction$GT$9serialize'),
           'bare': ('action', 0, 337, 'MultiSig$GT$9serialize'),
           'payload': ('action', 337, 469, '15serialize_field')}
KEYS = ('r', 's', 'v', 'signatureChainId', 'signatures', 'UnvalidatedCollection',
        'payload', 'multiSigUser', 'outerSigner', 'action')
CALLS = ('write_map_len', 'write_array_len', 'write_str', 'write_uint',
         'serialize_newtype_struct', 'serialize_field', 'to_hex_raw')


def source(name):
    group, pos, size, _ = SOURCES[name]
    return (PACKETS[group]/'rebuilt.bin').read_bytes()[pos:pos+size]


def read_object(elf, table, fn):
    section = elf.get_section(fn['st_shndx'])
    need(fn['st_value'] == 0 and section['sh_size'] == fn['st_size'], 'non-isolated function')
    fields = []
    for rel in elf.get_section_by_name('.rela'+section.name).iter_relocations():
        sym = table.get_symbol(rel['r_info_sym'])
        name = sym.name or elf.get_section(sym['st_shndx']).name
        kind = rel['r_info_type']
        need(kind in (2, 4, 9) and rel['r_addend'] == -4, 'unexpected x86-64 relocation')
        if kind == 2:
            data = elf.get_section(sym['st_shndx']).data()[sym['st_value']:]
            role, = [key for key in KEYS if data.startswith(key.encode()) and
                     (len(data) == len(key) or len(key) > 1)]
        elif 'primitive_types..U256' in name:
            role = 'U256'
        elif '..Action$u20$as' in name and '9serialize' in name:
            role = 'Action'
        else:
            role, = [call for call in CALLS if call+'17h' in name]
        fields.append(dict(offset=rel['r_offset'], width=4, kind=kind, addend=-4,
                           symbol=name, role=role))
    return dict(symbol=fn.name, body_sha256=sha(section.data()), fields=fields)


def recover(folder):
    from elftools.elf.elffile import ELFFile
    report = {}
    for key, (group, _, size, pattern) in SOURCES.items():
        found = []
        for path in sorted((folder/group).glob('*/multisig*.rcgu.o')):
            with path.open('rb') as stream:
                elf = ELFFile(stream)
                table = elf.get_section_by_name('.symtab')
                for fn in table.iter_symbols():
                    if (fn['st_info']['type'] == 'STT_FUNC' and fn['st_size'] == size
                            and pattern in fn.name):
                        record = read_object(elf, table, fn)
                        need(record['body_sha256'] == sha(source(key)), key+' body drift')
                        found.append((path.parent.name, record))
        need([run for run, _ in found] == ['1', '2'] and found[0][1] == found[1][1],
             key+' repeat build')
        report[key] = found[0][1]
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('folder', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    text = json.dumps(recover(args.folder), indent=2, sort_keys=True)+'\n'
    path = HERE/'objects.json'
    if args.write:
        path.write_text(text)
    need(text == path.read_text(), 'object records differ')
    print('Four function sections and all their compiler fields reproduced twice.')
