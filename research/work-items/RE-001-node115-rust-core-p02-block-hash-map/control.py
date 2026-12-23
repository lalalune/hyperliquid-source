"""Count bytes outside relocation fields where a build's function of LENGTH differs from #115 at ADDR. MIT.

control.py DEPS_DIR LENGTH ADDR SYMBOL_SUBSTRING  (library objects *.rcgu.o.rcgu.o and binary-crate objects *-cgu.N.rcgu.o)
"""
import glob
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'tools/byte_progress.py').is_file())
deps, size, addr, pat = sys.argv[1], int(sys.argv[2]), int(sys.argv[3], 16), sys.argv[4]
image = ELFFile(open(ROOT / 'artifacts/node/115/hl-node', 'rb'))
text = image.get_section_by_name('.text')
target = text.data()[addr - text['sh_addr']:addr - text['sh_addr'] + size]
for path in sorted(set(glob.glob(deps + '/*.rcgu.o.rcgu.o') + glob.glob(deps + '/*-cgu.*.rcgu.o'))):
    if open(path, 'rb').read(4) != bytes([127, 69, 76, 70]):
        continue
    obj = ELFFile(open(path, 'rb'))
    for sym in obj.get_section_by_name('.symtab').iter_symbols():
        if sym['st_size'] != size or sym['st_info']['type'] != 'STT_FUNC' or pat not in sym.name:
            continue
        sec = obj.get_section(sym['st_shndx'])
        body = sec.data()[sym['st_value']:sym['st_value'] + size]
        masked = set()
        rela = obj.get_section_by_name('.rela' + sec.name)
        for r in (rela.iter_relocations() if rela else ()):
            off = r['r_offset'] - sym['st_value']
            if 0 <= off < size:
                masked |= set(range(off, off + 4))
        diff = [i for i in range(size) if i not in masked and body[i] != target[i]]
        print(Path(path).name.split('.')[0], 'length', size, 'relocation fields', len(masked) // 4,
              'differing bytes outside them', len(diff), 'first', [hex(i) for i in diff[:6]])
