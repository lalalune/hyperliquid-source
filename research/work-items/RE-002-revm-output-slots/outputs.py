"""Check output layout at all 23 REVM registry function pointers in #115."""
from contextlib import ExitStack
import json
from pathlib import Path
import sys
import tomllib

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, constant, digest, frames, inspect, read, relocations, slots, text

HERE = Path(__file__).resolve().parent
BASE = 0x64c04c8
VERSIONS = {'v1': '36.0.1', 'v0': '36.0.0', 'zero': '36.0.3'}
DIS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def stores(code):
    ins = list(DIS.disasm(code, 0))
    assert sum(i.size for i in ins) == len(code)
    return [dict(offset=i.address, raw=i.bytes.hex(), operands=i.op_str)
            for i in ins if i.mnemonic == 'mov' and i.op_str.startswith('qword ptr [')
            and 'rsp' not in i.op_str and (' + 0x50],' in i.op_str or ' + 0x58],' in i.op_str)]


def descriptors(obj, init):
    _, code, fields = text(obj, init)
    refs = {f['symbol'] for f in fields if f['kind'] == 2}
    sections = [s for s in obj.iter_sections() if s.name in refs and
                s.name.startswith('.data.rel.ro') and s.data_size == 56]
    assert len(sections) == 23
    rows = []
    for i, sec in enumerate(sections):
        addr = BASE + 56*i
        raw = sec.data()
        assert raw == read(addr, 56, '.data.rel.ro') and raw[24:32] == bytes(8)
        ref, = relocations(obj, sec.name)
        assert (ref['offset'], ref['kind'], ref['addend']) == (24, 1, 0)
        dest = slots[addr+24]
        assert dest in frames
        rows.append(dict(address=addr, pointer=dest, symbol=ref['symbol'].removeprefix('.text.'),
                         descriptor_sha256=digest(raw)))
    assert len({r['pointer'] for r in rows}) == 23
    return dict(start=0x5c18c60, end=frames[0x5c18c60]['end'], source_length=len(code),
                source_body_sha256=digest(code)), rows


def check_edges(obj, row, functions, children):
    for edge in row['relocations']:
        key = edge['symbol']
        address = int(edge.get('relative', edge['destination']), 16)
        if key in functions:
            _, child = inspect(*functions[key], address)
            assert child['relocation_qualified']
            assert children.setdefault(hex(address), child) == child
        elif edge['kind'] == 2 and key.startswith('.rodata.'):
            raw = constant(obj, key)
            assert address == 0x943deb and len(raw) == 64 and raw == read(address, 64, '.rodata')
            edge['data'] = raw.hex()
        elif edge['kind'] == 2 and key.startswith('.data.rel.ro.'):
            raw = constant(obj, key)
            assert len(raw) == 40 and raw == read(address, 40, ".data.rel.ro")
            edge['table'] = [dict(source=r, target=slots[address+r['offset']])
                             for r in relocations(obj, key)]
            assert all(x['target'] in frames for x in edge['table'])
            assert [x['source']['offset'] for x in edge['table']] == list(range(0, 40, 8))
            for idx, entry in enumerate(edge['table']):
                ref, dest = entry['source'], entry['target']
                assert ref['kind'] == 1 and ref['addend'] == 0
                if idx in (1, 2):
                    assert dest == {1: 0x161be20, 2: 0x161bd80}[idx]
                    continue
                name = ref['symbol']
                assert name.startswith('.text.')
                local, = obj.get_section_by_name('.symtab').get_symbol_by_name(name[6:])
                _, code, fields = text(obj, local)
                assert len(code) == frames[dest]['end'] - dest
                if idx == 0:
                    _, clone = inspect(obj, local, dest)
                    back, = clone['relocations']
                    assert clone['relocation_qualified'] and back['symbol'] == key
                    assert back['destination'] == hex(address) and back['offset'] == 22
                    entry['backlink'] = back
                else:
                    assert not fields and code == read(dest, len(code), '.text')
                entry['body'] = code.hex()


def build(folder, negative, units=16):
    with ExitStack() as stack:
        functions = {}
        paths = sorted(folder.glob('*.revm_precompile-*.o'))
        assert len(paths) == units
        for path in paths:
            obj = ELFFile(stack.enter_context(path.open('rb')))
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if sym['st_size'] and sym['st_info']['type'] == 'STT_FUNC':
                    if sym.name in functions:
                        assert sym['st_info']['bind'] == 'STB_LOCAL'
                    functions[sym.name] = obj, sym
        root, = [pair for k, pair in functions.items() if '16init_precompiles17h' in k]
        init, methods = descriptors(*root)
        blob, helpers = bytearray(), {}
        for m in methods:
            a = m['pointer']
            obj, sym = functions[m['symbol']]
            body, row = inspect(obj, sym, a)
            row.update(source_offset=len(blob), descriptor=m['address'],
                       descriptor_sha256=m['descriptor_sha256'], stores=stores(body))
            blob.extend(body)
            if units == 15 and a == 0x5c3ae10:
                assert row['extent_mismatch'] and len(body) == 146
                assert 'point_evaluation3run17h' in row['relocations'][0]['symbol']
                first, = row['stores']
            elif negative:
                assert row['extent_mismatch'] and len(body) == row['end']-a+(12 if a == 0x5c3b440 else 8)
                first, extra = row['stores']
                assert extra['operands'] == first['operands'].split(' + ')[0]+' + 0x58], 0'
            else:
                assert row['relocation_qualified']
                first, = row['stores']
                assert stores(read(a, len(body), '.text')) == [first]
                if units == 16:
                    check_edges(obj, row, functions, helpers)
            assert ' + 0x50],' in first['operands']
            m.clear()
            m.update(row)
        return dict(initializer=init, records=methods, helpers=helpers), bytes(blob)


def main():
    results, blobs, locks = {}, {}, {}
    print('Linux x86-64 node #115', SHA)
    for tag, version in VERSIONS.items():
        d = Path('work/i17default'+tag)
        lock = (d/'Cargo.lock').read_bytes()
        packages = tomllib.loads(lock.decode())['package']
        package, = [p for p in packages if p['name'] == 'revm-precompile']
        assert package.pop('version') == version
        archive = package.pop('checksum')
        locks[tag] = packages
        result, blob = build(d/'a', tag == 'v0')
        assert (result, blob) == build(d/'b', tag == 'v0')
        result.update(lock_sha256=digest(lock), archive_sha256=archive)
        results[tag], blobs[tag] = result, blob
        print(version, 'two passes identical', len(blob), digest(blob), 'helpers', len(result['helpers']))
    assert locks['v0'] == locks['v1']
    assert blobs['v1'] == blobs['zero']
    split = Path('work/i17wrapv1')
    assert digest((split/'Cargo.lock').read_bytes()) == results['v1']['lock_sha256']
    alt, raw = build(split/'a', False, 15)
    assert (alt, raw) == build(split/'b', False, 15)
    kzg, = [r for r in alt['records'] if r.get('extent_mismatch')]
    assert kzg['start'] == 0x5c3ae10
    print('36.0.1 15 CGUs, two passes identical, extent mismatch', hex(kzg['start']), digest(raw))
    pos = results['v1']['records']
    for a, b, c in zip(pos, results['v0']['records'], results['zero']['records'], strict=True):
        assert a['start'] == b['start'] == c['start']
        assert a['object_cfi'] == c['object_cfi'] and a['lsda'] == c['lsda']
        print(hex(a['descriptor']), hex(a['start']), a['source_length'], b['source_length'],
              'store +50 at', a['stores'][0]['offset'], 'control +58 at', b['stores'][1]['offset'])
    for name, rows in [('outputs', pos), ('helpers', results['v1']['helpers'].values())]:
        print(name, len(rows), 'extent', sum(x['source_length'] for x in rows),
              'raw', sum(x['raw_equal_bytes'] for x in rows), 'fixed', sum(x['non_relocation_bytes'] for x in rows),
              'fields', sum(len(x['relocations']) for x in rows), 'LSDA', sum(len(x['lsda'])//2 for x in rows))
    print('Rejected one-bit change, shifted start and first field omission at each output')
    doc = dict(target_sha256=SHA, split=alt, positive=results['v1'], negative=results['v0'],
               later={k: v for k, v in results['zero'].items() if k not in ('records', 'helpers')},
               later_symbols=[r['symbol'] for r in results['zero']['records']])
    files = {'split.bin': raw, 'outputs.bin': blobs['v1'], 'control.bin': blobs['v0'],
             'records.json': (json.dumps(doc, indent=1)+'\n').encode()}
    assert sys.argv[1:] in ([], ['--write'])
    for name, body in files.items():
        if sys.argv[1:]:
            (HERE/name).write_bytes(body)
        assert (HERE/name).read_bytes() == body


if __name__ == '__main__':
    main()
