"""Separate Axum constructor selection from codegen-unit effects on #115."""
from collections import defaultdict
from contextlib import ExitStack
from pathlib import Path
import json
import sys

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import ELFFile, SHA, digest, frames, inspect, read, text

HERE = Path(__file__).resolve().parent
VA = 0x2d4c6d0
KEYS = {8: '6539a77ade815ba8', 6: 'b24111f82a893c6b', 0: '68f418aef5780dfb'}


def probe(copy, units):
    prefix = 'hl_i3929_h2_bin-'+KEYS[units]+'.hl_i3929_h2_lib-'
    paths = sorted(Path('work', 'i14ax-'+copy, 'release/deps').glob(prefix+'*.rcgu.o'))
    assert len(paths) == (units or 16)
    with ExitStack() as stack:
        funcs = defaultdict(list)
        for p in paths:
            elf = ELFFile(stack.enter_context(p.open('rb')))
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if s['st_size'] and s['st_info']['type'] == 'STT_FUNC':
                    funcs[s.name].append((elf, s))
        (obj, sym), = [pair for k, pairs in funcs.items() if k.startswith('_ZN4axum7routing26Router')
                       and 'into_make_service' in k for pair in pairs]
        assert ('with_connect_info' in sym.name) == (copy != 'plain')
        code, row = inspect(obj, sym, VA)
        assert row['relocation_qualified'] == bool(units)
        if not units or copy == 'plain':
            return code, row
        children = {}
        for r in row['relocations']:
            a = int(r['destination'], 16)
            if r['kind'] != 4 or a not in frames or a in children:
                continue
            k = r['symbol']
            (el, fn), = [(el, s) for el, s in funcs[k.removeprefix('.text.')]
                         if not k.startswith('.text.') or el is obj]
            if a in (0x23bb270, 0x23bb180):
                _, body, fields = text(el, fn)
                assert fields[0]['kind'] == 22 and fields[0]['offset'] == 21
                assert len(body) != frames[a]['end']-a
                child = dict(symbol=fn.name, start=a, end=frames[a]['end'], frame=frames[a],
                             source_length=len(body), source_sha256=digest(body),
                             extent_mismatch=True, relocations=fields)
            else:
                _, child = inspect(el, fn, a)
                assert child['relocation_qualified']
            children[a] = dict(child, first_field=r['offset'])
        assert set(children) == {0x23bb270, 0x23bb180, 0x2dd8b30, 0x2e02a70}
        return code, dict(row, helpers=list(children.values()), source_offset=0)


def main():
    builds = {}
    for n in (0, 6, 8):
        first, second = [probe(c, n) for c in ('a', 'b')]
        assert first == second
        builds[n] = first
        code, row = first
        print(n or 'default', digest(code), row['raw_equal_bytes'], row['equal_non_relocation_bytes'],
              row['non_relocation_difference_offsets'], 'lsda', len(row.get('lsda', ''))//2)
        for child in row.get('helpers', []):
            print(hex(child['start']), child['source_length'], child['end']-child['start'],
                  child.get('equal_non_relocation_bytes'))
    body, match = builds[8]
    old, control = builds[0]
    assert body == builds[6][0]
    offsets = [i for i,(x,y) in enumerate(zip(body, old)) if x != y]
    assert len(offsets) == 18 and offsets == control['non_relocation_difference_offsets']
    plain = {}
    for n in (0, 8):
        b, plain[n] = probe('plain', n)
        assert b == builds[n][0]
    pc = 0x2ae150d
    assert 0x2ae1360 <= pc < frames[0x2ae1360]['end']-5
    raw = read(0x2ae14f1, 0x2ae152f-0x2ae14f1, '.text')
    assert raw[:5].hex() == 'baa0000000'
    for site, dest in [(pc, VA), (0x2ae152a, 0x29f8780)]:
        op = read(site, 5, '.text')
        assert op[0] == 0xe8 and site+5+int.from_bytes(op[1:], 'little', signed=True) == dest
    doc = dict(target_sha256=SHA, records=[match], control=control, plain=plain,
               six_units=builds[6][1], caller=frames[0x2ae1360], at_2ae14f1=raw.hex())
    for name, content in [('router.bin', body), ('records.json', (json.dumps(doc, indent=1)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(content)
        else:
            assert not sys.argv[1:] and (HERE/name).read_bytes() == content


if __name__ == '__main__':
    main()
