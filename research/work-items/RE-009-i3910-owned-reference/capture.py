"""Read the producer operands and unwind sections directly from x86-64 ET_REL files."""
import hashlib
import json
import os
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

sys.dont_write_bytecode = True
repo = Path(os.environ['REPO']).resolve()
sys.path.insert(0, str(repo / 'research/work-items/RE-009-i3910-owned-placement'))
from compiler import fields, lit, compiler_frame, check, digest

specs = {
    'owned': {'OwnedDbDir3new17h': 0x16961b0, 'ArcInner$LT$db..owned_db_home..OwnedDbDir': 0x1696780},
    'hub': {'3hub7new_hub': 0x57c4420},
    'open': {'9OwnedHome4open': 0x57c6530},
}

def record(elf, sym):
    section = elf.get_section(sym['st_shndx'])
    begin, size = sym['st_value'], sym['st_size']
    check(elf.header['e_machine'] == 'EM_X86_64' and elf.header['e_type'] == 'ET_REL', 'Linux ET_REL')
    check(section['sh_addr'] == 0 and section['sh_flags'] & 4, 'text flags')
    raw = section.data()[begin:begin + size]
    items = []
    for off, kind, add, label, dest, value in fields(elf, section, begin, size):
        extra = lit(elf, dest, value, label)
        items.append(dict(offset=off, kind=kind, addend=add, symbol=label or dest.name, **extra))
    return dict(symbol=sym.name, linked=False, text=raw.hex(), sha256=digest(raw),
                relas=sorted(items, key=lambda r: r['offset']),
                **compiler_frame(elf, section, begin, size, False))

def inspect(folder, label):
    wanted = specs[label]
    out = {}
    for p in sorted(folder.glob('*.rcgu.o')):
        with p.open('rb') as f:
            if f.read(4) != b'\x7fELF':
                continue
            f.seek(0)
            elf = ELFFile(f)
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if s['st_info']['type'] != 'STT_FUNC' or not s['st_size']:
                    continue
                for name, va in wanted.items():
                    if name not in s.name:
                        continue
                    key = hex(va)
                    check(key not in out, 'ambiguous symbol ' + name)
                    out[key] = record(elf, s)
                    r = out[key]
                    print(key, len(r['text'])//2, len(r['relas']), r['sha256'], 'CIE/FDE/LSDA',
                          *[len(r[k])//2 for k in ('cie','fde','lsda')])
    check(set(out) == set(map(hex, wanted.values())), label + ' missing a function')
    return out

if __name__ == '__main__':
    all_rows = {}
    for arg in sys.argv[2:]:
        label, path = arg.split('=')
        all_rows.update(inspect(Path(path), label))
    Path(sys.argv[1]).write_text(json.dumps(all_rows, sort_keys=True, indent=2) + '\n')
