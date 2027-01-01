"""Extract the linker inputs from reconstructed Rust alone."""
import io
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
OLD = HERE.with_name('RE-005-i3912-signature-rmp-callees')
sys.path.insert(0, str(OLD))
from signature_replay import BUILD, ENTRIES, need, sha


def extract(kind, program):
    from elftools.elf.elffile import ELFFile
    elf = ELFFile(io.BytesIO(program))
    symbols = elf.get_section_by_name('.symtab')
    fn, = [s for s in symbols.iter_symbols()
           if kind+'..Signature' in s.name and '9serialize17h' in s.name
           and s['st_info']['type'] == 'STT_FUNC' and s['st_size'] == 389]
    text = elf.get_section(fn['st_shndx'])
    base = fn['st_value']
    pos = base - text['sh_addr']
    body = text.data()[pos:pos+fn['st_size']]
    need(body == bytes.fromhex((OLD/(kind+'.hex')).read_text()), 'compiled signature')
    ro = elf.get_section_by_name('.rodata')
    records = []
    for r in elf.get_section_by_name('.rela.text').iter_relocations():
        off = r['r_offset'] - base
        if not 0 <= off < len(body):
            continue
        sym = symbols.get_symbol(r['r_info_sym'])
        dest = sym['st_value'] + r['r_addend'] + 4
        need(dest == base+off+4+struct.unpack_from('<i', body, off)[0], 'compiler relocation')
        if r['r_info_type'] == 2:
            i = dest - ro['sh_addr']
            need(0 <= i < ro['sh_size'], 'key section')
            role = ro.data()[i:i+1].decode('ascii')
        else:
            need(r['r_info_type'] == 4 and body[off-1] == 0xe8 and
                 sym['st_info']['type'] == 'STT_FUNC' and r['r_addend'] == -4, 'call field')
            if 'primitive_types..U256' in sym.name and '9serialize' in sym.name:
                role = 'U256'
            else:
                need(sym.name.startswith('_ZN3rmp6encode'), 'writer symbol')
                role, = [s for s in ('write_str', 'write_map_len', 'write_array_len', 'write_uint')
                         if s+'17h' in sym.name]
        records.append(dict(offset=off, kind=r['r_info_type'], role=role,
                            symbol=sym.name, addend=r['r_addend']))
    return dict(symbol=fn.name, body_sha256=sha(body), fields=records)


def check_compiler(write=False):
    entries = {}
    for kind in ENTRIES:
        first, second = [extract(kind, (BUILD/run/kind).read_bytes()) for run in ('first', 'second')]
        need(first == second, 'independent build drift')
        entries[kind] = first
    text = json.dumps(entries, indent=2, sort_keys=True)+'\n'
    path = HERE/'compiler.json'
    if write:
        path.write_text(text)
    need(path.read_text() == text, 'compiler evidence')
    print('Two independent build pairs agree on all compiler inputs.')


if __name__ == '__main__':
    check_compiler('--write' in sys.argv)
