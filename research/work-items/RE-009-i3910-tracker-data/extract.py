"""Export unlinked tracker unwind records from two Linux Rust builds, without the node."""
import argparse
import io
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from byte_progress import digest, require

HERE = Path(__file__).resolve().parent
SYMBOL = '5entry22Entry$LT$K$C$V$C$A$GT$14or_insert_with17h'
SIZES = {'evm': (1635, 1523, 1543), 'hub': (1438,)}
RAW = '10bfcd494393e501c9ed589f35e343b302663a25c00ef88e019dd802370414b5'


def word(b, k):
    return struct.unpack_from('<I', b, k)[0]


def frame(elf, func):
    sh = func['st_shndx']
    text = elf.get_section(sh)
    name = func.name
    require(text.name == '.text.'+name and func['st_value'] == 0
            and text['sh_size'] == func['st_size'], 'whole compiler function')
    eh = elf.get_section_by_name('.eh_frame').data()
    rel = elf.get_section_by_name('.rela.eh_frame')
    syms = elf.get_section(rel['sh_link'])
    fields = {x['r_offset']: (x['r_info_type'], syms.get_symbol(x['r_info_sym']), x['r_addend'])
              for x in rel.iter_relocations()}
    require(len(fields) == rel.num_relocations(), 'duplicate relocation')
    p, = [i-8 for i, (kind, sym, add) in fields.items()
          if (kind, sym['st_shndx'], sym['st_value'], add) == (2, sh, 0, 0)]
    c = p+4-word(eh, p+4)
    fde = eh[p:p+4+word(eh, p)]
    cie = eh[c:c+4+word(eh, c)]
    require(len(cie) == 32 and len(fde) == 84 and word(fde, 12) == func['st_size']
            and {i for i in fields if c <= i < c+32 or p <= i < p+84} == {c+19, p+8, p+17},
            'unwind record extent or relocation set')
    kind, sym, add = fields[c+19]
    require((kind, sym.name, add) == (2, 'DW.ref.rust_eh_personality', 0), 'CIE PC32')
    kind, sym, add = fields[p+17]
    lsda = elf.get_section(sym['st_shndx'])
    require((kind, sym['st_value'], add) == (2, 0, 0)
            and lsda.name == '.gcc_except_table.'+name and lsda['sh_addralign'] == 4
            and not any(s['sh_type'] in ('SHT_RELA', 'SHT_REL') and s['sh_info'] == sym['st_shndx']
                        for s in elf.iter_sections()), 'unrelocated whole LSDA')
    return dict(symbol=name, text_bytes=func['st_size'], text_sha256=digest(text.data()),
                cie_offset=c, cie=cie.hex(), fde_offset=p, fde=fde.hex(), lsda=lsda.data().hex(),
                pc32_zero_addend={'cie+19': 'DW.ref.rust_eh_personality',
                                  'fde+8': text.name, 'fde+17': lsda.name}), text.data()


def objects(directory):
    result = {}
    for obj in sorted(directory.glob('probe.probe.*.rcgu.o')):
        raw = obj.read_bytes()
        elf = ELFFile(io.BytesIO(raw))
        require(elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64', 'Linux object')
        for f in elf.get_section_by_name('.symtab').iter_symbols():
            if f['st_info']['type'] == 'STT_FUNC' and SYMBOL in f.name:
                require(f.name not in result, 'ambiguous monomorph')
                if not result:
                    print(directory.name, obj.name, digest(raw))
                result[f.name] = frame(elf, f)
    require(len(result) == 3, 'tracker specialization count')
    return result


def extract(root):
    result, bodies, controls = {}, [], []
    order, threshold = (objects(root/mode) for mode in ('ctl_order', 'ctl_threshold'))
    for mode, sizes in SIZES.items():
        variants = objects(root/mode)
        for size in sizes:
            (rec, body), = [v for v in variants.values() if len(v[1]) == size]
            result[str(size)] = rec
            bodies.extend([body] * (2 if mode == 'hub' else 1))
            if mode != 'evm':
                continue
            other, shorter = order[rec['symbol']]
            same, changed = threshold[rec['symbol']]
            diff = [k for k, (x, y) in enumerate(zip(body, changed, strict=True)) if x != y]
            require(len(shorter) == size-4 and all(other[k] != rec[k] and same[k] == rec[k]
                    for k in ('fde', 'lsda')) and len(diff) == 1, 'order or threshold control')
            controls.append(dict(size=size, reversed_size=len(shorter), reversed_fde=other['fde'],
                                 reversed_lsda=other['lsda'], threshold_change=diff[0],
                                 threshold_same_unwind=True))
    require(digest(b''.join(bodies)) == RAW, 'unlinked carrier text')
    return {'raw_text_sha256': RAW, 'records': result, 'controls': controls}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('builds', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    require(not args.builds[0].samefile(args.builds[1]), 'distinct builds')
    first, second = map(extract, args.builds)
    require(first == second, 'independent compiler outputs disagree')
    raw = (json.dumps(first, indent=2, sort_keys=True)+'\n').encode()
    path = HERE/'compiler.json'
    if args.write:
        path.write_bytes(raw)
    require(path.read_bytes() == raw, 'stale compiler export')
    print('two builds, four distinct records and three control pairs', digest(raw))


if __name__ == '__main__':
    main()
