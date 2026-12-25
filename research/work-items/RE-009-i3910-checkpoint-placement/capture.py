"""RE-009 #3910. Read compiler objects only. This step has no node input."""
import hashlib
import io
import json
import re
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile


def check(test, why):
    if not test:
        raise ValueError(why)


def one(values):
    hit, = values
    return hit


def sha(data):
    return hashlib.sha256(data).hexdigest()


def i32(data, off=0):
    return struct.unpack_from('<i', data, off)[0]


def label(s):
    # ThinLTO's module identifier is specific to a compilation path.
    return re.sub(r'\.llvm\.\d+$', '', s)


def relas(obj, name):
    section = obj.get_section_by_name('.rela' + name)
    if not section:
        return []
    tab = obj.get_section(section['sh_link'])
    out = []
    for r in section.iter_relocations():
        s = tab.get_symbol(r['r_info_sym'])
        n = s.name or obj.get_section(s['st_shndx']).name
        out.append((r['r_offset'], n, r['r_info_type'], r['r_addend']))
    return sorted(out)


def record(buf, off):
    length = i32(buf, off) + 4
    check(8 < length <= len(buf) - off, 'invalid frame')
    return buf[off:off + length]


def unwind(obj, name, length):
    blob = obj.get_section_by_name('.eh_frame').data()
    refs = relas(obj, '.eh_frame')
    pos = one(off for off, sym, typ, add in refs
              if (sym, typ, add) == ('.text.' + name, 2, 0)) - 8
    fde = record(blob, pos)
    cie_pos = pos + 4 - i32(fde, 4)
    cie = record(blob, cie_pos)
    lsda = obj.get_section_by_name('.gcc_except_table.' + name)
    check(lsda and not relas(obj, lsda.name), 'expected fixed LSDA')
    check(i32(fde, 12) == length and fde[16] == 4, 'FDE extent')
    check([(o-pos, n, t, a) for o,n,t,a in refs if pos <= o < pos + len(fde)] ==
          [(8, '.text.' + name, 2, 0), (17, lsda.name, 2, 0)], 'FDE fields')
    check([(o-cie_pos, n, t, a) for o,n,t,a in refs if cie_pos <= o < cie_pos + len(cie)] ==
          [(19, 'DW.ref.rust_eh_personality', 2, 0)], 'CIE personality')
    return dict(fde=fde.hex(), cie=cie.hex(), lsda=lsda.data().hex())


def capture(folder):
    defs, functions = {}, {}
    for path in sorted(folder.glob('*.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        check(obj['e_type'] == 'ET_REL' and obj['e_machine'] == 'EM_X86_64', 'wrong object')
        unit = int(re.search(r'-cgu\.(\d+)\.', path.name)[1])
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            idx = sym['st_shndx']
            if not isinstance(idx, int) or not sym.name:
                continue
            defs.setdefault(sym.name, []).append((unit, obj, sym))
            if sym['st_info']['type'] == 'STT_FUNC':
                functions[unit, sym.name] = obj, sym

    def function(unit, name, primary=False):
        obj, sym = functions[unit, name]
        sec = obj.get_section(sym['st_shndx'])
        check(sym['st_value'] == 0 and sym['st_size'] == sec.data_size and
              sec.name == '.text.' + name, 'incomplete symbol ' + name)
        body = sec.data()
        fields = relas(obj, sec.name)
        previous = 0
        for off, ref, typ, add in fields:
            check(off >= previous and body[off:off+4] == bytes(4)
                  and typ in (2, 4, 9) and add == -4, 'expected PC-relative RELA ' + name)
            previous = off + 4
        raw = dict(unit=unit, section=sym['st_shndx'], symbol=name, raw=body.hex(), fields=fields)
        if primary:
            raw.update(unwind(obj, name, len(body)))
        return raw

    def local(unit, ref):
        sym = ref.removeprefix('.text.')
        if (unit, sym) in functions:
            return unit, sym
        return one((u, name) for u, name in functions if name == sym)

    def resolve(parent, key, count):
        edges = [s for _, s, t, a in parent['fields'] if t == 4 and key in s]
        check(len(edges) == count, 'unexpected call count ' + key)
        return local(parent['unit'], one(set(edges)))

    results = {}
    for unit, name in sorted(functions):
        if 'Table$LT$' not in name:
            continue
        if '4scan17h' in name:
            lane = 'prefix'
        elif '10checkpoint17h' in name:
            lane = one(k for k, text in [('slot', 'SlotKey'), ('account', 'Account'),
                                         ('contract', 'StoredCode')] if text in name)
        else:
            continue
        check(lane not in results, 'duplicate scanner')
        results[lane] = function(unit, name, True)
        if lane != 'prefix':
            fold = function(*resolve(results[lane], '5apply17h', 2), primary=True)
            results[lane + '_fold'] = fold
            results[lane + '_extend'] = function(*resolve(fold, '10par_extend17h', 1))
    check(len(results) == 10, 'four scanners and three pairs required')
    for lane in ('prefix', 'slot', 'account', 'contract'):
        results[lane + '_decode'] = function(*resolve(results[lane], '6decode17h', 1))
    for lane, key, count, role in [
        ('prefix', '6concat17h', 1, 'concat'), ('prefix', '6status17h', 1, 'status'),
        ('prefix', '..vec..Vec', 2, 'row_drop'), ('contract', 'StoredCode', 1, 'code_drop')
    ]:
        results[role] = function(*resolve(results[lane], key, count))
    for lane in ('prefix', 'slot', 'account', 'contract'):
        for key, count, role in [('drop_in_place$LT$rocksdb..db_iterator..DBRawIterator', 2 if lane == 'prefix' else 1, 'iterator'),
                                 ('ReadOptions', 1, 'options')]:
            child = function(*resolve(results[lane], key, count))
            check(results.setdefault(role, child)['raw'] == child['raw'], 'mismatched cleanup')
    labels = [s for result in results.values() if 'fde' in result
              for off, s, t, a in result['fields'] if t == 2]
    check(len(labels) == 4, 'expected one Location per scan')
    key = one(set(labels))
    _, obj, sym = one(defs[key])
    sec = obj.get_section(sym['st_shndx'])
    off, target, kind, add = one(relas(obj, sec.name))
    check((off, kind, add, sym['st_value'], sec.data_size) == (0, 1, 0, 0, 24), 'Location ABS64')
    length, line, col = struct.unpack('<QII', sec.data()[8:])
    check((line, col) == (109, 51), 'Location line')
    _, obj, sym = one(defs[target])
    start = sym['st_value']
    path = obj.get_section(sym['st_shndx']).data()[start:start + length].decode()
    check(length + 1 == sym['st_size'] and obj.get_section(sym['st_shndx']).data()[start+length] == 0
          and path.endswith('/src/db_iterator.rs'), 'Location file')
    for result in results.values():
        result['symbol'] = label(result['symbol'])
        result['fields'] = [(off, 'iterator_location' if s == key else label(s), t, a)
                            for off, s, t, a in result['fields']]
    return dict(location=dict(path=path, raw=sec.data().hex(),
                              relocation=[0, 'iterator_source_file', 1, 0]), functions=results)


if __name__ == '__main__':
    print(json.dumps(capture(Path(sys.argv[1])), indent=2, sort_keys=True))
