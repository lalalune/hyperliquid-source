"""Trace compiler calls in the smaller root-retention control without a target ELF."""
import json
import os
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile

sys.dont_write_bytecode = True
repo = Path(os.environ['REPO']).resolve()
sys.path.insert(0, str(repo / 'research/work-items/RE-009-i3910-owned-placement'))
from compiler import fields, check, digest

def functions(folder):
    for path in sorted(folder.glob('core_open.core_open.*.rcgu.o')):
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            check(elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64', 'ET_REL')
            for symbol in elf.get_section_by_name('.symtab').iter_symbols():
                if not (symbol['st_info']['type'] == 'STT_FUNC' and symbol['st_size']):
                    continue
                name = symbol.name
                if not any(token in name for token in ('9OwnedHome4open', '7open_cf17h',
                                                        'io..error..Error$GT$17h', '10dying_next17h')):
                    continue
                part = elf.get_section(symbol['st_shndx'])
                start, n = symbol['st_value'], symbol['st_size']
                body = part.data()[start:start+n]
                relas = []
                for pos, kind, add, label, sec, _ in fields(elf, part, start, n):
                    relas.append([pos, kind, add, (label or sec.name).removeprefix('.text.')])
                yield name, dict(text=body.hex(), sha256=digest(body), fields=sorted(relas))

def subtree(folder):
    all_items = list(functions(folder))
    nodes = {}
    def select(token, parent=None):
        if parent:
            incoming = {label for _,k,_,label in nodes[parent]['fields'] if k == 4 and token in label}
        else:
            incoming = {n for n,_ in all_items if token in n}
        name, = incoming
        row, = [r for n,r in all_items if n == name]
        nodes[name] = row
        print(token, len(row['text'])//2, row['sha256'])
        return name
    caller = select('9OwnedHome4open')
    inner = select('7open_cf17h', caller)
    select('io..error..Error$GT$17h', inner)
    select('10dying_next17h', inner)
    return nodes

if __name__ == '__main__':
    result = subtree(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(result, sort_keys=True, indent=2) + '\n')
