"""Extract compiler inputs, then verify the five actual links in a fresh PIE.

No captured node, prior addresses or previous comparison results are read here.
"""
from pathlib import Path
import hashlib
import json
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-009-i3910-shard-placement')
from extract import Crate, only, word, require


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Executable:
    def __init__(self, stream):
        elf = ELFFile(stream)
        assert elf['e_type'] == 'ET_DYN' and elf['e_machine'] == 'EM_X86_64'
        self.names = {}
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_shndx'] != 'SHN_UNDEF':
                self.names.setdefault(sym.name, []).append((sym['st_value'], sym['st_size']))
        self.segs = [(p['p_vaddr'], p['p_vaddr'] + p['p_filesz'], p.data())
                     for p in elf.iter_segments() if p['p_type'] == 'PT_LOAD']
        self.pointers = {r['r_offset']: r['r_addend']
                         for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
                         if r['r_info_type'] == 8}

    def read(self, at, n):
        return only(raw[at-a:at-a+n] for a,b,raw in self.segs if a <= at and at+n <= b)

    def match(self, name, row):
        pc, n = only(self.names[name])
        actual = self.read(pc, n)
        check = bytearray(actual)
        for i, *_ in row['fields']:
            check[i:i+4] = bytes(4)
        require(check.hex() == row['body'], name)
        return pc, actual


def export(objects, exe):
    crate = Crate(objects, 'shard_router')
    result, linked = {'trees': {}}, {}
    roles = {597: 'open', 616: 'hourly'}
    trees = set()
    for name in sorted(crate.symbols):
        if 'shard_router5route' not in name:
            continue
        row, rel = crate.record(name)
        pc, final = exe.match(name, row)
        # The CIE back-distance belongs to this object's layout alone.
        # extract.record has already resolved the pointer and validated the CIE.
        row['fde'] = row['fde'][:8] + '00000000' + row['fde'][16:]
        assert result.setdefault('route', row) == row
        metadata = crate.data(rel)
        assert result.setdefault('data', metadata) == metadata
        dest = {i: pc+i+4+word(final, i) for i in (220, 597, 616, 927, 1038)}
        slots = [exe.pointers[dest[220]+8*i] for i in range(29)]
        pool = slots[0]
        assert slots == list(range(pool, pool+58, 2))
        assert exe.read(pool,58) == ''.join(metadata['prefixes']).encode()
        table, refs = crate.source(rel[220])
        assert table == bytes(232) and list(sorted(refs)) == list(range(0,232,8))
        assert len({v[0] for v in refs.values()}) == 1
        assert all(refs[i][1:3] == (1, i//4) for i in refs)
        here = dest[927]
        assert exe.read(here+8,16) == struct.pack('<QII',16,51,18)
        assert exe.read(exe.pointers[here],16) == b'db/src/db_hub.rs'
        for i, role in roles.items():
            body, _ = crate.function(rel[i])
            callee, raw = exe.match(rel[i][0], body)
            assert rel[i][1:3] == (9,-4) and exe.pointers[dest[i]] == callee
            assert result.setdefault(role, body) == body
            assert linked.setdefault(role, [callee, len(raw), digest(raw)]) == [callee,len(raw),digest(raw)]
        tree, tree_rel = crate.function(rel[1038])
        tree_pc, raw = exe.match(rel[1038][0], tree)
        assert dest[1038] == tree_pc and tree_pc not in trees
        trees.add(tree_pc)
        leaf, count = word(raw,44), word(raw,92)
        width, rem = divmod(count-10,11)
        assert rem == 0 and leaf == (count+9) & ~7
        assert tree['fields'][-2][0] == 835
        tree['location'] = crate.location(tree_rel[835])
        assert str(width) not in result['trees']
        result['trees'][str(width)] = tree
        linked[str(width)] = dict(start=pc, sha256=digest(final), prefix_pool=pool, fields=dest,
                                  tree_sha256=digest(raw))
    assert sorted(result['trees']) == ['32','36','48','72']
    print('Actual linked PIE', json.dumps(linked,sort_keys=True), file=sys.stderr)
    return result


if __name__ == '__main__':
    d = Path(sys.argv[1])
    with (d/'target/release/shard-router').open('rb') as stream:
        result = export(d/'objects', Executable(stream))
    print(json.dumps(result, sort_keys=True, separators=(',',':')))
