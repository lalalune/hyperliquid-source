#!/usr/bin/env python3
"""fncmp.py OBJDIR REGEX ADDR:LEN ...  masked compare of harness functions with #115 extents.

For every STT_FUNC in OBJDIR/*.o whose name matches REGEX and whose size equals LEN, print EQUAL when
every byte outside the object's relocation fields equals #115 at ADDR, else the count and first offset
of differing bytes. Used for the supporting rows of offline.log (both copies, the AssetWire set 0x1847cb0 and the
alloy-primitives 1.7.3 negative control); the registered windows are checked by census.py.
"""
import glob, importlib.util, re, sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('alt_state_census', HERE.parent / 'RE-008-alt-state-decoders/census.py')
shared = importlib.util.module_from_spec(spec)
spec.loader.exec_module(shared)


def relocs(e):
    out = dict()
    for s in e.iter_sections():
        if s.header.sh_type == 'SHT_RELA':
            out.setdefault(s.header.sh_info, []).extend((r['r_offset'], r['r_info_type']) for r in s.iter_relocations())
    return out


def funcs(objdir, rx):
    for p in sorted(glob.glob(objdir + '/*.o')):
        with open(p, 'rb') as f:
            if f.read(4) != bytes.fromhex('7f454c46'):
                continue
            f.seek(0)
            e = ELFFile(f)
            st = e.get_section_by_name('.symtab')
            if not st:
                continue
            rels = relocs(e)
            for sym in st.iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC' or not isinstance(sym['st_shndx'], int) or not re.search(rx, sym.name):
                    continue
                v = sym['st_value']
                b = e.get_section(sym['st_shndx']).data()[v:v + sym['st_size']]
                mask = set()
                for o, t in rels.get(sym['st_shndx'], []):
                    mask.update(range(o - v, o - v + (8 if t == 1 else 4)))
                yield sym.name, b, mask


def main():
    t = shared.Target()
    objdir, rx = sys.argv[1], sys.argv[2]
    want = [(int(a, 16), int(n)) for a, n in (x.split(':') for x in sys.argv[3:])]
    for name, b, mask in funcs(objdir, rx):
        cells = []
        for a, n in want:
            if n == len(b):
                tb = t.read(a, n)
                d = [i for i in range(n) if i not in mask and b[i] != tb[i]]
                cells.append('%x:%s' % (a, 'EQUAL' if not d else 'diff%d@%x' % (len(d), d[0])))
        if cells:
            print('%5d %s  %s' % (len(b), name, '  '.join(cells)))


if __name__ == '__main__':
    main()
