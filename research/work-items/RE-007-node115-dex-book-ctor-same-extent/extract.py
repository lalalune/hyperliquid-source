#!/usr/bin/env python3
"""Rebuild the harness and extract the book STT_FUNC body and its relocations.

Needs rustc 1.95.0 and the crates in harness/Cargo.lock (indexmap 2.7.1, hashbrown 0.15.2,
rustc-hash 2.1.0). Writes OUT/body.bin and OUT/relocations.json; with --check, compares
them to the committed body.bin and windows.json instead.
"""
import glob, json, os, subprocess, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile
HERE = Path(__file__).resolve().parent
def main():
    args = [a for a in sys.argv[1:] if not a.startswith('-')]
    out = Path(args[0] if args else 'work/dex-book-ctor').resolve()
    env = dict(os.environ, CARGO_INCREMENTAL='0', RUSTFLAGS='-C save-temps')
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--locked', '--offline', '--quiet',
                    '--target-dir', str(out / 'target')], cwd=HERE / 'harness', env=env, check=True)
    hits = []
    for path in sorted(glob.glob(str(out / 'target/release/deps/bkc-*.rcgu.o'))):
        elf = ELFFile(open(path, 'rb'))
        sym = [s for s in elf.get_section_by_name('.symtab').iter_symbols()
               if s.name == 'book' and s['st_info']['type'] == 'STT_FUNC' and s['st_shndx'] != 'SHN_UNDEF']
        if sym:
            hits.append((path, elf, sym[0]))
    assert len(hits) == 1, hits
    path, elf, s = hits[0]
    sec = elf.get_section(s['st_shndx'])
    body = sec.data()[s['st_value']:s['st_value'] + s['st_size']]
    symtab = elf.get_section_by_name('.symtab')
    relocs = []
    for rs in elf.iter_sections():
        if rs['sh_type'] == 'SHT_RELA' and rs['sh_info'] == s['st_shndx']:
            for r in rs.iter_relocations():
                off = r['r_offset'] - s['st_value']
                if 0 <= off < len(body):
                    row = {'offset': off, 'type': r['r_info_type'], 'width': 4, 'addend': r['r_addend'],
                           'symbol': symtab.get_symbol(r['r_info_sym']).name}
                    if row['type'] == 22:
                        row['relaxation'] = 'gottpoff-ie-le'
                    relocs.append(row)
    relocs.sort(key=lambda r: r['offset'])
    if '--check' in sys.argv:
        committed = (HERE / 'body.bin').read_bytes()
        rec = json.loads((HERE / 'windows.json').read_text())['records'][0]['relocations']
        strip = lambda rows: [{k: v for k, v in r.items() if k != 'symbol'} for r in rows]
        print('body equal', body == committed, len(body))
        print('relocations equal (symbol names aside)', strip(relocs) == strip(rec), len(relocs))
        return 0 if body == committed and strip(relocs) == strip(rec) else 1
    out.mkdir(parents=True, exist_ok=True)
    (out / 'body.bin').write_bytes(body)
    (out / 'relocations.json').write_text(json.dumps(relocs, indent=1) + chr(10))
    print(len(body), 'bytes', len(relocs), 'relocations')
    return 0
if __name__ == '__main__':
    sys.exit(main())
