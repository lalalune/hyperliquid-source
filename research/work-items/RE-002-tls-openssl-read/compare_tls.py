"""Compare full compiler sections, follow their call edges, and reject the other shutdown."""
from collections import defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, digest, frames, inspect, read

HERE = Path(__file__).resolve().parent
READ, STOP, HAND, OTHER = 0x16d5070, 0x17259c0, 0x1725b10, 0x15d1880
ROOTS = {
    READ: '_ZN7openssl3ssl18SslStream$LT$S$GT$11read_uninit17h',
    STOP: '_ZN10native_tls18TlsStream$LT$S$GT$8shutdown17h',
    HAND: '_ZN10native_tls30MidHandshakeTlsStream$LT$S$GT$9handshake17h',
}
LONG = 0x14cdcf0
CALLS = {LONG: (0x15d2480, 0x15d2501), READ: (0x1703500, 0x170357d), STOP: (0x1703390, 0x17033b4),
         HAND: (0x1706070, 0x17060f1), OTHER: (0x15d27d0, 0x15d27fb)}
DIS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
with open('artifacts/node/115/hl-node', 'rb') as fp:
    node = ELFFile(fp)
    dyn = node.get_section_by_name('.dynsym')
    imports = {r['r_offset']: dyn.get_symbol(r['r_info_sym']).name
               for r in node.get_section_by_name('.rela.dyn').iter_relocations()
               if r['r_info_type'] == 6}


def caller(addr):
    start, site = CALLS[addr]
    code = read(start, frames[start]['end']-start, '.text')
    ins, = [i for i in DIS.disasm(code, start) if i.address == site]
    assert ins.mnemonic == 'call' and ins.bytes[0] == 0xe8
    assert site+5+struct.unpack('<i', ins.bytes[1:])[0] == addr
    return dict(frame=frames[start], site=site, instruction=ins.bytes.hex())


def edges(row, funcs, helpers):
    for ref in row['relocations']:
        k = ref['symbol']
        addr = int(ref.get('relative', ref['destination']), 16)
        if addr in imports:
            assert ref['kind'] == 9 and imports[addr] == k
            ref['import'] = k
        elif k == '_rjem_sdallocx':
            assert addr == 0x635de30 and ref['kind'] == 9
        else:
            pair, = funcs[k]
            _, child = inspect(*pair, addr)
            assert helpers.setdefault(hex(addr), child) == child


def measure(mode, copy):
    directory = Path('work/i21'+mode)
    if mode in ('split', 'inner'):
        directory = Path('work/i21ssl73')
        copy = mode+'-'+copy
    with ExitStack() as stack:
        funcs = defaultdict(list)
        paths = sorted((directory/copy).glob('*.rcgu.o'))
        assert len(paths) == {'tls8': 16, 'v18': 16, 'split': 28, 'inner': 6}.get(mode, 32)
        for path in paths:
            obj = ELFFile(stack.enter_context(path.open('rb')))
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                if s['st_size'] and s['st_info']['type'] == 'STT_FUNC':
                    funcs[s.name].append((obj, s))
        if mode == 'tls8':
            assert not any(k.startswith(tuple(ROOTS.values())) for k in funcs)
            assert any('hyper_tls..stream..MaybeHttpsStream' in k for k in funcs)
            return dict(lock=digest((directory/'Cargo.lock').read_bytes()), objects=len(paths),
                        absent=list(ROOTS.values())), b''
        records, helpers, blob = [], {}, bytearray()
        roots = {LONG: ROOTS[READ], OTHER: ROOTS[STOP]} if mode == 'split' else ROOTS
        if mode == 'inner':
            roots = {OTHER: '_ZN10native_tls3imp18TlsStream$LT$S$GT$8shutdown17h'}
        for addr, name in roots.items():
            pair, = [pair for key, items in funcs.items() if key.startswith(name) for pair in items]
            body, row = inspect(*pair, addr)
            row['source_offset'] = len(blob)
            blob.extend(body)
            if mode in ('ssl73', 'split', 'inner'):
                assert row['relocation_qualified'] and not row['lsda']
                row['caller'] = caller(addr)
                edges(row, funcs, helpers)
                if addr == STOP:
                    _, twin = inspect(*pair, OTHER)
                    assert twin['relocation_qualified']
                    twin['caller'] = caller(OTHER)
                    edges(twin, funcs, helpers)
            elif mode == 'v14' and addr == HAND:
                ref = row['relocations'][0]
                assert ref['offset'] == 69
                child, = funcs[ref['symbol']]
                _, helpers['0x16d5310'] = inspect(*child, 0x16d5310)
            records.append(row)
        result = dict(lock=digest((directory/'Cargo.lock').read_bytes()), records=records, helpers=helpers)
        if mode == 'ssl73':
            result['alternate'] = twin
        if mode == 'inner':
            assert set(helpers) == {'0x14cdba0', '0x15ea120', '0x15dd590'}
            assert all(h['relocation_qualified'] for h in helpers.values())
        if mode == 'split':
            result['alternate'] = records.pop()
            assert {k for k, r in helpers.items() if r.get('relocation_qualified')} == {
                '0x14c4d00', '0x14cdba0', '0x15ea120'}
        return result, bytes(blob)


def main():
    print('Linux x86-64 node #115', SHA)
    results = {}
    for mode in ('ssl73', 'split', 'inner', 'v14', 'v18', 'tls8'):
        result, data = measure(mode, 'a')
        assert (result, data) == measure(mode, 'b')
        results[mode] = result
        if mode == 'tls8':
            assert result['lock'] == results['ssl73']['lock']
            print(mode, result['lock'], 'two builds, all three symbols absent in 16 root objects')
            continue
        print(mode, result['lock'], 'two builds', digest(data))
        for r in result['records'] + list(result['helpers'].values()):
            print(hex(r['start']), r['source_length'], r['end']-r['start'],
                  r.get('raw_equal_bytes'), r.get('relocation_qualified'),
                  r.get('non_relocation_difference_offsets', [])[:10])
        if mode == 'ssl73':
            print('held twin', hex(STOP), result['records'][1]['raw_equal_bytes'])
        emit(mode+'.bin', data)
    assert [r['source_length'] for r in results['v14']['records']] == [932, 335, 308]
    assert all(r['relocation_qualified'] for r in results['v14']['records'][1:])
    assert results['v14']['helpers']['0x16d5310']['source_length'] == 657
    assert [r['source_length'] for r in results['v18']['records']] == [932, 5, 82]
    assert {a for a, h in results['ssl73']['helpers'].items() if h.get('relocation_qualified')} == {
        '0x16d4f20', '0x16ce230', '0x17263b0', '0x16d5310', '0x15ea120'}
    primary, split = results.pop('ssl73'), results.pop('split')
    assert split['lock'] == primary['lock']
    assert split['alternate']['source_body_sha256'] == primary['alternate']['source_body_sha256']
    assert split['alternate']['source_body_sha256'] == primary['records'][1]['source_body_sha256']
    inner = results.pop('inner')
    assert inner['lock'] == primary['lock']
    chosen, = inner.pop('records')
    assert chosen['source_body_sha256'] == primary['alternate']['source_body_sha256']
    primary['held'] = primary['records'][1]
    primary['records'][1] = chosen
    primary['records'].extend(split.pop('records'))
    primary['inner'] = inner
    doc = dict(target_sha256=SHA, **primary, split=split, controls=results)
    emit('records.json', (json.dumps(doc, indent=1)+'\n').encode())


def emit(name, data):
    if sys.argv[1:] == ['--write']:
        (HERE/name).write_bytes(data)
    else:
        assert not sys.argv[1:] and (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
