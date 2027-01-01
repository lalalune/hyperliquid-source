"""Extract drop_in_place::<wait_inner::{closure}> from a build of RE-001-foundation-shell-wait-2c7fa40.

Build first (needs the crates.io registry cache, Rust 1.95.0):
  bash research/work-items/RE-001-foundation-shell-wait-2c7fa40/build.sh TARGET_DIR
then: python3 extract.py TARGET_DIR   (writes bodies.bin and probe.json next to this file)
The body and relocations come from the post-ThinLTO object (-Csave-temps), not the linked binary.
"""
import json
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

HERE = Path(__file__).resolve().parent
PREFIX = '_RINvNtCsgEmfK2I1SDS_4core3ptr13drop_in_placeNCNvCs'
TAIL = '_24foundation_spawn_wrapper10wait_inner0E'


def main(target_dir):
    deps = Path(target_dir) / 'x86_64-unknown-linux-gnu/release/deps'
    hits = []
    for path in sorted(deps.glob('foundation_spawn_wrapper-*.foundation_spawn_wrapper.*-cgu.*.rcgu.o')):
        elf = ELFFile(path.open('rb'))
        symtab = elf.get_section_by_name('.symtab')
        for sym in symtab.iter_symbols():
            if sym.name.startswith(PREFIX) and TAIL in sym.name and sym['st_size'] and sym['st_info']['type'] == 'STT_FUNC':
                sec = elf.get_section(sym['st_shndx'])
                body = sec.data()[sym['st_value']:sym['st_value'] + sym['st_size']]
                rels = []
                for rs in elf.iter_sections():
                    if isinstance(rs, RelocationSection) and rs['sh_info'] == sym['st_shndx']:
                        for r in rs.iter_relocations():
                            if sym['st_value'] <= r['r_offset'] < sym['st_value'] + sym['st_size']:
                                rsym = symtab.get_symbol(r['r_info_sym'])
                                rels.append(dict(offset=r['r_offset'] - sym['st_value'], type=r['r_info_type'], symbol=rsym.name, addend=r['r_addend']))
                hits.append((path.name.split('.', 1)[1], sym.name, body, rels))
    if len(hits) != 1:
        raise SystemExit('expected exactly one definition, found %d' % len(hits))
    obj, name, body, rels = hits[0]
    (HERE / 'bodies.bin').write_bytes(body)
    (HERE / 'probe.json').write_text(json.dumps(dict(functions=[dict(symbol=name, object=obj, offset=0, length=len(body), relocations=rels)]), indent=1, sort_keys=True) + '\n')
    print('%s %s %d B relocations %s' % (obj, name, len(body), [(r['offset'], r['type'], r['symbol'], r['addend']) for r in rels]))
    print('bodies.bin', body.hex())


if __name__ == '__main__':
    main(sys.argv[1])
