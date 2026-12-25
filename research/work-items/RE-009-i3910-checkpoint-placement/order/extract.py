"""Capture role-preserving order experiments from unexecuted Rust artifacts."""
from collections import defaultdict
import io
import json
from pathlib import Path
import re
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from capture import check, i32, label, one, relas, sha, unwind

MATRIX = ['default-14'] + ['cgu-' + str(i) for i in (8, 12, 16, 20, 24)] + [
    'order-' + str(i) for i in range(12)]
LANES = ('slot', 'account', 'contract')


def read_build(folder):
    # Locate scanner -> fold -> Rayon in these local objects by their own
    # compiler relocations. No target operands or previously inferred labels.
    live = defaultdict(list)
    symbols = {}
    for row in (folder / 'nm.txt').read_text().splitlines():
        va, n, kind, name = row.split()
        check(kind in ('t', 'T'), 'unexpected symbol kind')
        live[label(name)].append((int(va, 16), int(n, 16)))
    for path in sorted(folder.glob('*.o')):
        unit = int(re.search(r'-cgu\.(\d+)\.', path.name)[1])
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for symbol in elf.get_section_by_name('.symtab').iter_symbols():
            index = symbol['st_shndx']
            if not isinstance(index, int) or symbol['st_info']['type'] != 'STT_FUNC':
                continue
            name = symbol.name
            if label(name) not in live:
                continue
            section = elf.get_section(index)
            check(symbol['st_value'] == 0 and section.data_size == symbol['st_size'] and
                  section.name == '.text.' + name, 'non-whole section')
            va, length = one(live[label(name)])
            check(length == section.data_size, 'linker size changed')
            rs = relas(elf, section.name)
            value = dict(unit=unit, index=index, name=label(name), va=hex(va),
                         size=length, raw_sha256=sha(section.data()),
                         field_offsets=[off for off, *_ in rs])
            calls = [(off, label(target.removeprefix('.text.')))
                     for off, target, kind, add in rs if (kind, add) == (4, -4)]
            if '5apply17h' in name:
                frame = unwind(elf, name, length)
                fde = bytes.fromhex(frame['fde'])
                # In the ET_REL FDE the only object-relative field is +4.
                check(i32(fde) + 4 == len(fde), 'object FDE size')
                value.update(cfi_sha256=sha(fde[:4]+fde[8:]),
                             lsda_sha256=sha(bytes.fromhex(frame['lsda'])))
            check(value['name'] not in symbols, 'ambiguous local symbol')
            symbols[value['name']] = value, calls

    def related(name, tag, count):
        sites = [(off, ref) for off, ref in symbols[name][1] if tag in ref]
        check(len(sites) == count, 'missing call ' + tag)
        ref = one(set(n for off, n in sites))
        return ref, [o for o, _ in sites]

    roles = {}
    for lane, hint in zip(LANES, ['SlotKey', 'Account', 'StoredCode']):
        scan = one(n for n in symbols if '10checkpoint17h' in n and hint in n)
        fold, fs = related(scan, '5apply17h', 2)
        dispatch, ds = related(fold, '10par_extend17h', 1)
        decoder, dec = related(scan, '6decode17h', 1)
        for tag, name in [('', scan), ('_fold', fold), ('_extend', dispatch),
                          ('_decode', decoder)]:
            roles[lane + tag] = symbols[name][0]
        roles[lane]['fold_offsets'] = fs
        roles[lane]['decode_offsets'] = dec
        roles[lane + '_fold']['dispatch_offsets'] = ds
    prefix = one(n for n in symbols if '4scan17h' in n and 'SlotKey' in n)
    roles['prefix'] = symbols[prefix][0]
    check(len({r['name'] for r in roles.values()}) == len(roles), 'merged roles')
    return roles


def main(root):
    result = {}
    for variant in MATRIX:
        try:
            rows = read_build(root / variant)
        except (KeyError, ValueError, FileNotFoundError) as exc:
            result[variant] = dict(error=type(exc).__name__ + ' ' + str(exc).replace(str(root), '.'))
        else:
            result[variant] = dict(symbols=rows)
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == '__main__':
    main(Path(sys.argv[1]))
