"""Follow Builder::header operands from a JSON response constructor in #115."""
from collections import defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, compare, digest, frames, inspect, read, relocations, slots, text

HERE = Path(__file__).resolve().parent
HEADER = 0x2acc470
NAME = '_ZN4http8response7Builder6header17h'
DIS = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DIS.detail = True


def caller():
    a = 0x2e3cb60
    body = read(a, frames[a]['end']-a, '.text')
    ins = [i for i in DIS.disasm(body, a) if 0x2e3dcef <= i.address <= 0x2e3dd18]
    assert [i.mnemonic for i in ins] == ['lea']*4 + ['mov', 'mov', 'call']
    assert ins[-1].address == 0x2e3dd18 and ins[-1].operands[0].imm == HEADER
    literals = {}
    for i, j, expected in [(0, 4, b'Content-Type'), (1, 5, b'application/json')]:
        x = ins[i]
        start = x.address + x.size + x.operands[1].mem.disp
        length = ins[j].operands[1].imm
        assert read(start, length, '.rodata') == expected
        literals[hex(start)] = expected.decode()
    return dict(frame=frames[a], start=ins[0].address, code=body[ins[0].address-a:0x2e3dd1d-a].hex(),
                literals=literals)


def table(pair, base, functions, methods):
    elf, sym = pair
    sec = elf.get_section(sym['st_shndx'])
    assert sym['st_size'] == sec.data_size == 40 and sec.data() == bytes(40)
    refs = list(relocations(elf, sec.name))
    assert [r['offset'] for r in refs] == list(range(0, 40, 8))
    for f in refs:
        assert f['kind'] == 1 and not f['addend']
        a = slots[base+f['offset']]
        f['target'] = hex(a)
        obj, = functions[f['symbol'].removeprefix('.text.')]
        _, b, fields = text(*obj)
        assert frames[a]['end'] == a+len(b)
        raw = read(a, len(b), '.text')
        match = compare(b, raw, fields)
        assert match['relocation_qualified']
        assert not compare(b, bytes([raw[0]^1])+raw[1:], fields)['relocation_qualified']
        record = dict(symbol=obj[1].name, frame=frames[a], fields=fields, source=digest(b),
                      target=digest(raw), **match)
        assert methods.setdefault(hex(a), record) == record
    return refs


def measure(path, mode):
    with ExitStack() as stack:
        funcs, data = defaultdict(list), defaultdict(list)
        for p in sorted((path/mode).glob('*.o')):
            elf = ELFFile(stack.enter_context(p.open('rb')))
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if s['st_size']:
                    dest = funcs if s['st_info']['type'] == 'STT_FUNC' else data
                    dest[s.name].append((elf, s))
        assert digest((path/'Cargo.lock').read_bytes()) == digest((HERE/'bytes.lock').read_bytes())
        names = sorted(k for k in funcs if k.startswith(NAME))
        assert len(names) == 2
        roots = [inspect(*funcs[k][0], HEADER) for k in names]
        body, row = roots[0]
        assert body == roots[1][0] and row['relocations'] == roots[1][1]['relocations']
        row.update(symbols=names, mode=mode, lock=digest((HERE/('bytes.lock' if mode == 'newer' else 'Cargo.lock')).read_bytes()))
        if mode in ('base', 'units', 'newer'):
            assert len(body) == {'base': 1051, 'units': 861, 'newer': 1015}[mode]
            assert row['extent_mismatch']
            if mode == 'base':
                assert any('From$LT$alloc..vec' in f['symbol'] for f in row['relocations'])
            return body, row
        assert row['relocation_qualified'] and row['raw_equal_bytes'] == 920
        assert len(row['relocations']) == 22
        helpers, tables, methods = {}, {}, {}
        for f in row['relocations']:
            a = int(f.get('relative', f['destination']), 16)
            key = f['symbol'].removeprefix('.text.')
            if f['offset'] in (412, 472, 481):
                assert a == {412: 0x6403fc0, 472: 0x64040e8, 481: 0x64040c0}[f['offset']]
                if mode == 'import':
                    pair, = data[key]
                    tables[hex(a)] = table(pair, a, funcs, methods)
            elif key in ('_rjem_malloc', '_rjem_sdallocx', '_Unwind_Resume', 'memcpy'):
                assert a == {'_rjem_malloc': 0x6355830, '_rjem_sdallocx': 0x635de30,
                             '_Unwind_Resume': 0x63f0a50, 'memcpy': 0x64df508}[key]
            elif f['offset'] in (861, 948, 974, 1004):
                assert a == (0x141e264 if f['offset'] == 861 else 0x1680cab)
            elif hex(a) not in helpers:
                obj, = funcs[key]
                _, helpers[hex(a)] = inspect(*obj, a)
        assert set(helpers) == {'0x2e51370', '0x2ab3ff0', '0x2a030a0', '0x2aca2a0',
                                '0x2ab3fa0', '0x2ab0600'}
        failed = {a: r['source_length'] for a, r in helpers.items()
                  if not r.get('relocation_qualified')}
        if mode == 'import':
            assert failed == {'0x2e51370': 479} and len(methods) == 14
        else:
            assert failed == {'0x2e51370': 1184, '0x2ab3ff0': 512}
        return body, dict(row, helpers=helpers, tables=tables, methods=methods)


def emit(name, data):
    if sys.argv[1:] == ['--write']:
        (HERE/name).write_bytes(data)
    else:
        assert not sys.argv[1:] and (HERE/name).read_bytes() == data


def main():
    site = caller()
    print('Linux x86-64 #115', SHA, site['literals'], flush=True)
    builds = {}
    for mode in ('import', 'base', 'high', 'units', 'newer'):
        x, y = [measure(Path('work/http-header-115')/d, mode) for d in ('c', 'd')]
        assert x == y
        body, row = x
        builds[mode] = row
        if mode == 'import':
            code = body
        print(mode, 'two builds, two symbols', len(body), digest(body),
              row.get('raw_equal_bytes'), row.get('equal_non_relocation_bytes'), flush=True)
        for a, h in row.get('helpers', {}).items():
            print(a, h['source_length'], h['end']-h['start'], h.get('relocation_qualified'), flush=True)
        for a, r in row.get('methods', {}).items():
            print(a, r['raw_equal_bytes'], r['bytes'], r['equal_non_relocation_bytes'], flush=True)
    assert len({r['lock'] for r in builds.values()}) == 2
    assert builds['high']['source_body_sha256'] == digest(code)
    doc = dict(target_sha256=SHA, bodies_sha256=digest(code), caller=site,
               records=[dict(builds.pop('import'), source_offset=0)], controls=builds)
    emit('bodies.bin', code)
    emit('records.json', (json.dumps(doc, indent=1)+'\n').encode())


if __name__ == '__main__':
    main()
