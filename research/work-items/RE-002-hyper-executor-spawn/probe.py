"""Compare the Hyper executor, Tokio task spawn, and two client cleanup paths."""
from collections import defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, bindings, compare, constant, digest, frames, inspect, read, relocations, slots, text, unwind
sys.path.insert(0, 'research/work-items/RE-002-tls-shutdown-conversion')
from replay import controls

HERE = Path(__file__).resolve().parent
EXEC, SPAWN, CONN, FLAT = 0x15e2020, 0x15c8880, 0x16f21f0, 0x2a98950
SITES = {EXEC: [(0x15b1340, 0x15b30ac)], SPAWN: [(EXEC, 0x15e20c1)],
         CONN: [(0x16f1af0, 0x16f1bd5), (0x16f7ec0, 0x16fa8b7)],
         FLAT: [(0x2b77710, 0x2b7780f), (0x2b72cc0, 0x2b72d9b)]}


def callers(addr):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    result = []
    for a, site in SITES[addr]:
        ins, = [i for i in md.disasm(read(a, frames[a]['end']-a, '.text'), a) if i.address == site]
        assert ins.bytes[0] == 0xe8 and site+5+struct.unpack('<i', ins.bytes[1:])[0] == addr
        result.append(dict(start=a, end=frames[a]['end'], site=site, instruction=ins.bytes.hex()))
    return result


def spawn(elf, sym):
    sec, body, fields = text(elf, sym)
    frame = frames[SPAWN]
    assert frame['end']-SPAWN == len(body) == 600
    target = read(SPAWN, 600, '.text')
    tls, = [f for f in fields if f['kind'] == 22]
    assert tls['offset'] == 97 and 'runtime7context7CONTEXT' in tls['symbol']
    assert body[94:101].hex() == '4c8b3d00000000' and target[94:101].hex() == '49c7c7d0eeffff'
    tls.update(relaxation='gottpoff-ie-le', thread_pointer_offset=-0x1130)
    assert struct.unpack_from('<i', target, 97)[0] == tls['thread_pointer_offset']
    refs = bindings(SPAWN, target, [f for f in fields if f is not tls])
    refs.insert(2, tls)
    assert [r['offset'] for r in refs] == sorted(f['offset'] for f in fields)
    result = compare(body, target, refs)
    assert result['relocation_qualified']
    for i in range(len(refs)):
        assert not compare(body, target, refs[:i]+refs[i+1:])['relocation_qualified']
    mask = {r['offset']+j for r in refs for j in range(4)}
    for i in range(len(body)):
        if i in mask:
            continue
        bad = target[:i]+bytes([target[i]^1])+target[i+1:]
        if 94 <= i < 97:
            try:
                compare(body, bad, refs)
            except ValueError as exc:
                assert 'psABI rewrite' in str(exc)
            else:
                raise AssertionError('unexpected TLS opcode accepted')
        else:
            assert compare(body, bad, refs)['non_relocation_difference_offsets'] == [i]
    cfi, lsda = unwind(elf, sec, len(body))
    fde = frame['fde']
    raw = read(fde, int.from_bytes(read(fde, 4), 'little')+4, '.eh_frame')
    assert raw[16] == 4 and cfi.rstrip(b'\0') == raw[21:].rstrip(b'\0')
    assert lsda == read(frame['lsda'], len(lsda))
    return body, dict(result, start=SPAWN, end=frame['end'], symbol=sym.name, frame=frame,
                      source_length=600, source_body_sha256=digest(body), target_body_sha256=digest(target),
                      object_cfi=cfi.hex(), target_cfi=raw[21:].hex(), lsda=lsda.hex(), relocations=refs,
                      controls=dict(flips=result['non_relocation_bytes'], omissions=len(refs), opcode_flips=3))


def previous(a, row):
    name = 'RE-002-i3929-harness-same-extent-' + ('wave2' if a in (EXEC, CONN) else 'census')
    p = Path('research/work-items')/name
    old, = [r for r in json.loads((p/'census.json').read_bytes())['records'] if r['start'] == a]
    assert old['target_body_sha256'] == row['target_body_sha256']
    pos = old['source_offset']
    body = (p/'bodies.bin').read_bytes()[pos:pos+row['bytes']]
    assert digest(body) == old['source_body_sha256']
    result = compare(body, read(a, len(body)), old['relocations'])
    assert not result['relocation_qualified'] and result['raw_equal_bytes'] == old['raw_equal_bytes']
    return result


def libraries():
    expected = {0x64df508: ('memcpy', 'libc.so.6', 'GLIBC_2.14'),
                0x64dfe68: ('SSL_free', 'libssl.so.3', 'OPENSSL_3.0.0'),
                0x64dfe70: ('BIO_meth_free', 'libcrypto.so.3', 'OPENSSL_3.0.0')}
    found = {}
    with open('artifacts/node/115/hl-node', 'rb') as fp:
        elf = ELFFile(fp)
        names = {v['vna_other']: (lib.name, v.name)
                 for lib, entries in elf.get_section_by_name('.gnu.version_r').iter_versions()
                 for v in entries}
        syms = elf.get_section_by_name('.dynsym')
        ver = elf.get_section_by_name('.gnu.version')
        for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
            addr = r['r_offset']
            if addr in expected:
                assert r['r_info_type'] == 6
                i = r['r_info_sym']
                found[addr] = (syms.get_symbol(i).name, *names[ver.get_symbol(i)['ndx']])
    assert found == expected
    return found


def alternate(rep, rows):
    results = {}
    selected = {r['symbol']: r['start'] for r in rows if r['start'] != CONN}
    for p in sorted((Path('work/tokio-envelope-115')/rep/'16').glob('driver.stream.*rcgu.o')):
        with p.open('rb') as fp:
            elf = ELFFile(fp)
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if not s['st_size'] or s.name not in selected:
                    continue
                a = selected[s.name]
                assert a not in results
                if a == EXEC:
                    _, record = inspect(elf, s, a)
                    assert record['relocation_qualified']
                    edge, = [r for r in record['relocations'] if r['offset'] == 162]
                    assert selected[edge['symbol']] == SPAWN
                _, body, fields = text(elf, s)
                results[a] = dict(length=len(body), digest=digest(body), fields=fields)
    assert {k: v['length'] for k, v in results.items()} == {EXEC: 257, SPAWN: 549, FLAT: 460}
    return results


def build(rep):
    funcs = defaultdict(list)
    with ExitStack() as stack:
        for p in sorted((Path('work/tokio-envelope-115')/rep/'17').glob('driver.*rcgu.o')):
            if not p.name.startswith(('driver.stream.', 'driver.hyper-', 'driver.tokio-',
                                      'driver.futures_util-', 'driver.hyper_tls-', 'driver.bytes-')):
                continue
            e = ELFFile(stack.enter_context(p.open('rb')))
            for s in e.get_section_by_name('.symtab').iter_symbols():
                if s['st_size']:
                    funcs[s.name].append((e, s))

        def resolve(label, owner=None):
            pairs = funcs[label.removeprefix('.text.')]
            pair, = [pair for pair in pairs if not label.startswith('.text.') or pair[0] is owner]
            return pair

        rows, helpers, code = [], [], bytearray()
        def helper(owner, ref):
            label = ref['symbol']
            dst = int(ref.get('relative', ref['destination']), 16)
            pair = resolve(label, owner)
            body, row = inspect(*pair, dst)
            row['source_offset'] = len(code)
            code.extend(body)
            helpers.append(row)
            return row

        for a, key in [(EXEC, '4Exec7execute17h8780781a5143f83e'), (SPAWN, '5spawn17hc9a32c9761cddb79'),
                       (CONN, '189drop_in_place$LT$hyper..proto..h1..conn..Conn$LT$hyper_tls'),
                       (FLAT, '1164drop_in_place$LT$futures_util..future..try_future..try_flatten')]:
            n = frames[a]['end']-a
            pairs = [pair for k, values in funcs.items() if key in k for pair in values
                     if pair[1]['st_size'] == n and pair[1]['st_info']['type'] == 'STT_FUNC']
            if a == CONN:
                pairs = [pair for pair in pairs if inspect(*pair, a)[1]['relocation_qualified']]
            e, s = only(pairs)
            if a == SPAWN:
                assert s.name == spawn_label
                b, row = spawn(e, s)
            else:
                b, row = inspect(e, s, a)
                row['controls'] = controls(row, b)
            assert row['relocation_qualified']
            row.update(source_offset=len(code), callers=callers(a), previous=previous(a, row))
            rows.append(row)
            code.extend(b)
            refs = {r['offset']: r for r in row['relocations']}
            if a == EXEC:
                spawn_label = refs[162]['symbol']
                assert refs[162]['destination'] == hex(SPAWN)
                obj, sym = resolve(refs[111]['symbol'])
                vtable = constant(obj, sym.name)
                assert vtable == read(0x6401830, 32) == struct.pack('<QQQQ', 0, 504, 8, 0)
                links = list(relocations(obj, obj.get_section(sym['st_shndx']).name))
                assert [(f['offset'], f['kind'], f['addend']) for f in links] == [(0, 1, 0), (24, 1, 0)]
                for f in links:
                    f['destination'] = hex(slots[0x6401830+f['offset']])
                    assert helper(obj, f)['relocation_qualified']
                row['vtable'] = dict(raw=vtable.hex(), links=links)
                obj, sym = resolve(refs[154]['symbol'])
                loc = constant(obj, sym.name)
                assert struct.unpack_from('<II', loc, 16) == (49, 21)
                path, = relocations(obj, obj.get_section(sym['st_shndx']).name)
                assert constant(obj, path['symbol']).rstrip(b'\0').endswith(b'hyper-0.14.16/src/common/exec.rs')
                assert read(slots[0x64017d8], 37) == b'z_forks/hyper-fork/src/common/exec.rs'
                assert struct.unpack('<QII', read(0x64017e0, 16)) == (37, 46, 21)
                for off, dst in [(111, 0x6401830), (154, 0x64017d8)]:
                    assert int(refs[off]['destination'], 16) == dst
                assert helper(e, refs[239])['relocation_qualified']
            elif a == SPAWN:
                assert all(refs[i]['symbol'] == refs[150]['symbol'] for i in (488, 531, 582))
                for i in (150, 181, 220, 398, 423):
                    helper(e, refs[i])
            elif a == CONN:
                for i in (53, 66, 108, 152, 221):
                    helper(e, refs[i])
            else:
                for i in (56, 116, 131, 143):
                    helper(e, refs[i])
        assert len(helpers) == 17 and sum(bool(h.get('relocation_qualified')) for h in helpers) == 12
        return dict(target_sha256=SHA, records=rows, helpers=helpers, control=alternate(rep, rows)), bytes(code)


def only(pairs):
    pair, = pairs
    return pair


def main():
    doc, code = build('a')
    assert (doc, code) == build('b')
    libs = libraries()
    for row in doc['records']:
        for ref in row['relocations']:
            addr = int(ref.get('destination', '0'), 16)
            if addr in libs:
                assert ref['symbol'] == libs[addr][0]
    doc['globals'] = libs
    print('Linux x86-64 #115', SHA)
    print('16 CGUs', [(hex(a), r['length']) for a, r in doc['control'].items()])
    print('GLOB_DAT', libs)
    print('VA, source, target, raw, fixed equal, fixed total, qualified, prior raw')
    for r in doc['records']+doc['helpers']:
        print(hex(r['start']), r['source_length'], r['end']-r['start'], r.get('raw_equal_bytes'),
              r.get('equal_non_relocation_bytes'), r.get('non_relocation_bytes'),
              r.get('relocation_qualified'), r.get('previous', {}).get('raw_equal_bytes'))
    for name, data in [('bodies.bin', code), ('records.json', (json.dumps(doc, indent=1)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        else:
            assert not sys.argv[1:] and (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
