"""Read ThinLTO node objects, preserving symbol identity across codegen units."""
from io import BytesIO

from elftools.elf.elffile import ELFFile
from frames import unwind
from walk import require


class Objects:
    def __init__(self, folder):
        self.functions = {}
        self.relas = {}
        for path in sorted(folder.glob('hl.node.*.o')):
            elf = ELFFile(BytesIO(path.read_bytes()))
            require(elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64', 'architecture')
            table = elf.get_section_by_name('.symtab')
            for s in table.iter_symbols():
                if s['st_info']['type'] != 'STT_FUNC' or not isinstance(s['st_shndx'], int):
                    continue
                self.functions.setdefault(s.name, []).append((elf, s))
            for section in elf.iter_sections():
                if section['sh_type'] != 'SHT_RELA':
                    continue
                refs = self.relas.setdefault((elf, section['sh_info']), {})
                for r in section.iter_relocations():
                    off = r['r_offset']
                    require(off not in refs, 'duplicate RELA')
                    refs[off] = (r['r_info_type'], r['r_addend'], table.get_symbol(r['r_info_sym']))

    def find(self, *parts):
        name, = [n for n in self.functions if all(p in n for p in parts)
                 and (not parts[0].startswith('startup') or n.endswith(parts[0]))]
        return name

    def text(self, name):
        (elf, sym), = self.functions[name]
        index = sym['st_shndx']
        section = elf.get_section(index)
        require(section.name.startswith('.text.') and sym['st_value'] == 0
                and section.data_size == sym['st_size'] > 0, 'STT_FUNC extent')
        return elf, index, section.data()

    def links(self, elf, index):
        return self.relas.get((elf, index), {})

    def frame(self, elf, index, size):
        section = elf.get_section(index)
        name = section.name.removeprefix('.text.').removeprefix('unlikely.')
        lsda = elf.get_section_index('.gcc_except_table.' + name)
        eh = elf.get_section_index('.eh_frame')
        links = {}
        for off, (kind, add, s) in self.links(elf, eh).items():
            dst = s['st_shndx']
            if dst == index or dst == lsda:
                require(dst not in links and kind == 2 and add == s['st_value'] == 0, 'FDE link')
                links[dst] = off
        pos = links[index] - 8
        raw = b''
        if lsda is not None:
            require(links[lsda] == pos + 17 and not self.links(elf, lsda), 'LSDA link')
            raw = elf.get_section(lsda).data()
        return unwind(elf.get_section(eh), pos, size), raw


def symbol(elf, s):
    if s.name:
        return s.name
    require(s['st_info']['type'] == 'STT_SECTION', 'unnamed reference')
    return elf.get_section(s['st_shndx']).name.removeprefix('.text.').removeprefix('unlikely.')
