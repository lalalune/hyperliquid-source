"""Extract one ET_REL symbol and its exception metadata from the locked build."""
import json
import sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
records = json.loads((here.parent / 'RE-002-i3929-harness-same-extent-census/census.json').read_text())['records']
symbol, = {r['source_symbol'] for r in records if r['start'] == 0x15da450}
found = 0
for path in Path(sys.argv[1]).glob('hl_hf*.o'):
    raw = path.read_bytes()
    if raw.startswith(b'\x7fELF') and ('.text.' + symbol).encode() in raw:
        with path.open('rb') as f:
            obj = ELFFile(f)
            code = obj.get_section_by_name('.text.' + symbol)
            if not code:
                continue
            found += 1
            if obj.get_section_by_name(".rela.gcc_except_table." + symbol) is not None:
                raise ValueError("unexpected LSDA relocations")
            syms = obj.get_section_by_name('.symtab')
            def rels(name):
                for r in obj.get_section_by_name('.rela.' + name).iter_relocations():
                    s = syms.get_symbol(r['r_info_sym'])
                    yield [r['r_offset'], r['r_info_type'], r['r_addend'],
                           s.name or obj.get_section(s['st_shndx']).name]
            matches = [r for r in rels('eh_frame') if symbol in r[-1]]
            start = matches[0][0] - 8
            eh = obj.get_section_by_name('.eh_frame').data()
            size = int.from_bytes(eh[start:start+4], 'little') + 4
            result = dict(symbol=symbol, text=code.data().hex(),
                          relocations=list(rels('text.' + symbol)),
                          lsda=obj.get_section_by_name('.gcc_except_table.' + symbol).data().hex(),
                          fde=eh[start:start+size].hex(),
                          frame_relocations=[[off-start, *rest] for off, *rest in matches])
            print(json.dumps(result, indent=2, sort_keys=True))
if found != 1:
    raise ValueError(f'expected one connector drop object, got {found}')
