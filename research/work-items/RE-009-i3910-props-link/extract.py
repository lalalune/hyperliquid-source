#!/usr/bin/env python3
"""Read only save-temps ELF objects and the previous *unlinked* Rust build."""
import io
import json
from pathlib import Path
import re
import struct
import sys
from collections import defaultdict

from image import GROUP, check, one, sha, ELFFile

sys.path.insert(0, str(Path('tools').resolve()))
import unwind_compare_115 as uw

SOURCE = Path('research/work-items/RE-009-node115-rocksdb-checkpoint-properties/rebuilt.hex')
SOURCE_HASH = '026bb3db225d73fea0b3b264cb03f494afb8a67f197b6f86cb468fb7f39173fc'
# Source order and byte extents in rebuilt.hex. No previous binding or target records.
RANGES = [(14064, 272), (15494, 2369), (2910, 2300), (14702, 376),
          (6482, 86), (8464, 1188), (1360, 1317)]


def encode(obj):
    if isinstance(obj, bytes):
        return obj.hex()
    raise TypeError(type(obj))


def section_id(k):
    return '%s:%d' % k


class Objects:
    def __init__(self, deps):
        self.elf, self.unwind, self.functions = {}, {}, {}
        self.defs = defaultdict(list)
        for path in sorted(deps.glob('*.o')):
            m = re.search(r'\.(node115_rocksdb_checkpoint|checkpoint_properties)[-.].*-cgu\.(\d+)\.', path.name)
            if not m:
                continue
            data = path.read_bytes()
            if data[:4] != b'\x7fELF':
                continue
            unit = ('rocks' if m[1].startswith('node') else 'probe') + m[2]
            check(unit not in self.elf, 'multiple builds, use a fresh target')
            self.elf[unit] = obj = ELFFile(io.BytesIO(data))
            self.unwind[unit] = uw.Object(data)
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                n = s['st_shndx']
                if not isinstance(n, int) or not s.name:
                    continue
                self.defs[s.name].append(((unit, n), s['st_value']))
                if s['st_info']['type'] == 'STT_FUNC' and s['st_value'] == 0 and s['st_size']:
                    check(s['st_size'] == len(obj.get_section(n).data()), 'not one function per section')
                    self.functions[unit, n] = s.name

    def data(self, key):
        return self.elf[key[0]].get_section(key[1]).data()

    def edges(self, key):
        unit, idx = key
        obj = self.elf[unit]
        rel = obj.get_section_by_name('.rela' + obj.get_section(idx).name)
        if rel is None:
            return
        check(rel['sh_info'] == idx, 'wrong relocation target')
        tab = obj.get_section(rel['sh_link'])
        for entry in rel.iter_relocations():
            symbol = tab.get_symbol(entry['r_info_sym'])
            loc, value = symbol['st_shndx'], symbol['st_value']
            child = None
            if isinstance(loc, int):
                child = (unit, loc)
            elif symbol.name in self.defs:
                child, value = one(self.defs[symbol.name])
            yield ({'offset': entry['r_offset'], 'kind': entry['r_info_type'],
                    'addend': entry['r_addend'], 'symbol': symbol.name or obj.get_section(loc).name},
                   child, value)

    def constant(self, key):
        raw = self.data(key)
        edges = list(self.edges(key))
        if not edges:
            return {'literal': raw.decode()}
        field, child, base = one(edges)
        check(field['offset'] == 0 and field['kind'] == 1, 'expected absolute path pointer')
        zero, count, line, column = struct.unpack('<QQII', raw)
        off = field['addend'] + base
        path = self.data(child)[off:off+count]
        check(not zero and len(path) == count, 'source Location')
        return {'file': path.decode(), 'line': line, 'column': column}

    def function(self, key, root):
        unit, index = key
        raw = self.data(key)
        fields = []
        for field, child, value in self.edges(key):
            off = field['offset']
            check(field['kind'] in (2, 4, 9) and field['addend'] == -4 and not value and
                  raw[off:off+4] == bytes(4), 'unexpected Rust relocation')
            if child:
                field['section'] = section_id(child)
            fields.append(field)
        result = {'symbol': self.functions[key], 'text': raw.hex(), 'fields': fields}
        if root:
            cfi = self.unwind[unit].frame(index, 0)
            check(cfi is not None and cfi['range'] == len(raw), 'compiler FDE')
            # Preserve exact LLVM unwind inputs including final object padding.
            x = self.unwind[unit]
            i, pos, end, _, _ = x._sites[index, 0]
            fde = x.section(i)[pos:end]
            rels = x.relocations(i)
            check(sorted(o-pos for o in rels if pos <= o < end) == [8, 17] and
                  x.place(rels[pos+8]) == (index, 0), 'FDE field set')
            table, off = x.place(rels[pos+17])
            lsda = x.section(table)
            check(off == 0 and not x.relocations(table) and
                  lsda == cfi['lsda'] + bytes(-len(cfi['lsda']) % 4), 'fixed compiler table')
            check(fde[8:12] == bytes(4) and fde[16:] == cfi['cfa'] and
                  fde[16:21] == bytes([4, 0, 0, 0, 0]), 'FDE relocations')
            result.update(fde=fde.hex(), table=lsda.hex(), unwind=cfi)
        return result


def extract(deps):
    check(sha(SOURCE.read_bytes()) == SOURCE_HASH, 'compiler input changed')
    raw = bytes.fromhex(SOURCE.read_text())
    objs = Objects(deps)
    roots, functions, constants = {}, {}, {}
    for va, (offset, size) in zip(GROUP, RANGES, strict=True):
        # Two probe monomorphs survive only in the probe crate. The tiny Vec
        # wrapper occurs in two library CGUs; take the one inside the collector.
        candidates = [key for key in objs.functions if objs.data(key) == raw[offset:offset+size]]
        if len(candidates) > 1:
            check(size == 86, 'unexpected duplicate build')
            candidates = [key for key in candidates if key[0] == 'rocks08']
        key = one(candidates)
        roots[hex(va)] = section_id(key)
        functions[section_id(key)] = objs.function(key, True)
        for field, child, _ in objs.edges(key):
            if child is None:
                continue
            if field['kind'] == 2:
                constants[section_id(child)] = objs.constant(child)
            elif section_id(child) not in functions:
                functions[section_id(child)] = objs.function(child, False)
    # Two disjoint callers ground the collector/Vec/outer-bulk entries.
    # Independently recover the sorter's own local cleanup edge too.
    anchors = {}
    for role, off, count in [('collector', 0, 421), ('fold', 9652, 649)]:
        key = one(k for k in objs.functions if objs.data(k) == raw[off:off+count])
        anchors[role] = section_id(key)
        functions[section_id(key)] = objs.function(key, False)
    sorter = one(k for k in objs.functions if section_id(k) in functions and
                 'driftsort_main' in objs.functions[k])
    cleanup = one(child for field, child, _ in objs.edges(sorter)
                  if child and child[0] == sorter[0] and field['kind'] == 4)
    check('drop_in_place' in objs.functions[cleanup], 'sort cleanup')
    functions[section_id(cleanup)] = objs.function(cleanup, False)
    return {'roots': roots, 'anchors': anchors, 'functions': functions, 'constants': constants}


if __name__ == '__main__':
    obj = extract(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(obj, indent=2, sort_keys=True, default=encode)+'\n')
    print('compiler input', sha(Path(sys.argv[2]).read_bytes()))
    for key, v in sorted(obj['functions'].items()):
        print(key, len(v['text']) // 2, len(v['fields']), v['symbol'][-45:])
    print('constants', obj['constants'])
