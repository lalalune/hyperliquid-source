"""Static bindings for the 304-byte validator vote row removal in node #115."""
import argparse
import io
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-vote-membership-2d9a900'))
from search import c, edge, fde_extents, frame, linked, sha
from verify import callers, check_cie, helper, unwind

START = 0x2dcabb0
COPY = 0x64df508
CALLEES = [0x1d6ac70, 0x24ca9c0, 0x26dfbe0, COPY, 0x2439e00, COPY, 0x24e44d0, COPY, 0x2dff560]


def load(root):
    models = []
    for path in sorted(root.glob('retain.vote_maps*.o')):
        obj = c.Obj(path)
        models.extend((obj, f) for f in obj.funcs)
    [(obj, fn)] = [(o, f) for o, f in models if 'ValidatorL1VoteAction' in f[0]
                   and '5L1Map' in f[0] and '6remove' in f[0] and f[0].startswith('_RNvM')]
    return obj, fn, models


def compare(root):
    t = c.Target()
    print('node115', c.SHA)
    frames = {r['start']: r for r in fde_extents.eh_frame_records(t.raw)[1]}
    assert callers(t, {START})[START] == [['0x28cd7a0', '0x28cf3af']]
    for pc, dest in [(0x28cf3bc, 0x2933d10), (0x28cf3c6, 0x2933720)]:
        edge(t, 0x28cd7a0, pc, dest)
    assert t.read(0x28cf398, 7) == bytes.fromhex('4981c458400000')
    print('caller', hex(0x28cf380), t.read(0x28cf380, 80).hex())
    elf = c.ELFFile(io.BytesIO(t.raw))
    sec = elf.get_section_by_name('.rela.dyn')
    [r] = [r for r in sec.iter_relocations() if r['r_offset'] == COPY]
    assert elf.get_section(sec['sh_link']).get_symbol(r['r_info_sym']).name == 'memcpy'
    assert (r['r_info_type'], r['r_addend']) == (6, 0)

    _, miss, _ = load(root/'4')
    print('four units', len(miss[1]), sha(miss[1]))
    assert len(miss[1]) == 850
    obj, fn, models = load(root/'16')
    source = fn[1]
    end = frames[START]['end']
    assert end == t.fde[START] == START+len(source) == 0x2dcb03b
    fields = c.rows_for(fn)
    body = t.read(START, len(source))
    diff = c.byte_progress.compare(source, body, fields)
    assert diff['relocation_qualified'] and linked(START, body, fields) == CALLEES
    counts, errors, _ = c.operand_check(t, obj, fn, START)
    assert not errors
    symbol = c.demangle([fn[0]])[0]
    print(symbol, sha(source), sha(body), diff)
    print(hex(START), body.hex())
    eh = frame(t, obj, fn, frames[START])
    helpers = {}
    placed = bytearray(source)
    for dest, field, (x, kind, sym, add) in zip(CALLEES, fields, fn[2], strict=True):
        assert add == -4 and kind == (9 if dest == COPY else 4)
        name = c.demangle([sym.name])[0]
        print(x, kind, add, name, hex(dest))
        field.update(destination=hex(dest), symbol=name)
        assert source[x:x+4] == bytes(4)
        struct.pack_into('<i', placed, x, dest+add-(START+x))
        if dest == COPY:
            assert name == 'memcpy' and source[x-2:x] == b'\xff\x15'
            continue
        assert source[x-1] == 0xe8
        [(o, f)] = [(unit, child) for unit, child in models if child[0] == sym.name]
        result = helper(t, o, f, dest)
        assert result['status'] == 'qualified'
        if dest == 0x26dfbe0:
            result['cie'] = check_cie(t, o, f, frames[dest])
            result['unwind'] = unwind(t, o, f, frames[dest])
        else:
            result['unwind'] = frame(t, o, f, frames[dest])
        assert result['unwind']['extra_source_nops'] == 0
        child_fields = c.rows_for(f)
        targets = linked(dest, t.read(dest, len(f[1])), child_fields)
        result['references'] = [hex(x) for x in targets]
        if dest == 0x24ca9c0:
            assert targets == [0x24e9af0]*5
            names = {s.name or o.sections[s['st_shndx']].name.removeprefix('.text.')
                     for _, _, s, _ in f[2]}
            [(unit, cmp_fn)] = [(u, g) for u, g in models if g[0] in names]
            assert len(names) == 1 and cmp_fn[0] != fn[2][0][2].name
            more = helper(t, unit, cmp_fn, 0x24e9af0)
            assert more['status'] == 'qualified'
            assert more['source'] == helpers['0x1d6ac70']['source']
            more['unwind'] = frame(t, unit, cmp_fn, frames[0x24e9af0])
            more['references'] = [hex(x) for x in linked(
                0x24e9af0, t.read(0x24e9af0, len(cmp_fn[1])), c.rows_for(cmp_fn))]
            result['comparison_helper'] = more
        helpers[hex(dest)] = dict(result, symbol=name)
        print(hex(dest), helpers[hex(dest)])
    assert placed == body and len(helpers) == 6
    assert fn[2][4][2].name != fn[2][8][2].name
    assert helpers['0x2439e00']['source'] == helpers['0x2dff560']['source']

    def accept(a, code):
        return (c.byte_progress.compare(source, code, fields)['relocation_qualified']
                and linked(a, code, fields) == CALLEES)

    for delta in (-1, 1):
        assert not accept(START+delta, t.read(START+delta, len(body)))
    for i in range(len(body)):
        changed = bytearray(body)
        changed[i] ^= 1
        assert not accept(START, changed)
    same = t.bylen[len(source)]
    assert [a for a in same if c.byte_progress.compare(
        source, t.read(a, len(source)), fields)['relocation_qualified']] == [START]
    print('unique among', len(same), 'equal lengths, rejected both shifts and', len(body), 'flips')
    row = dict(start=START, end=end, rust_symbol=symbol, comparison=diff,
               component='foundation', dependency=None, offset=0, helpers=helpers,
               caller='0x28cd7a0', call_site='0x28cf3af', operands=dict(counts),
               symbol='L1Map removal of a ValidatorL1VoteAction with a 128-byte tracker',
               raw_equal_bytes=diff['raw_equal_bytes'], unwind=eh, relocations=fields,
               body_sha256=sha(source), target_body_sha256=sha(body))
    doc = dict(target_sha256=c.SHA, crate='vote_maps', windows_total=1,
               bytes_total=len(source), raw_equal_bytes=row['raw_equal_bytes'],
               unique_bodies=1, windows=[row])
    return {'bodies.bin': source, 'census.json': (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert __debug__
    for file, data in compare(args.root).items():
        print(file, sha(data))
        if args.write:
            (HERE/file).write_bytes(data)
        else:
            assert (HERE/file).read_bytes() == data
