"""Compare the Tokio MPSC send and drop reached by a Hyper HTTPS client."""
from collections import defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, compare, constant, digest, frames, inspect, read, relocations, slots
sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'RE-002-tls-shutdown-conversion'))
from replay import controls

HERE = Path(__file__).resolve().parent
SEND, DROP, TWIN = 0x14e2080, 0x16f2b70, 0x16f6460
CALLS = {SEND: [(0x15af9d0, 0x15afb06), (0x15b0100, 0x15b0206)],
         DROP: [(0x16f14a0, 0x16f1515), (0x16f7ec0, 0x16f9936)],
         TWIN: [(0x16d3050, 0x16d3186), (0x16d3e20, 0x16d3f26)]}


def callers(a):
    result = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for x, site in CALLS[a]:
        target = read(x, frames[x]['end']-x, '.text')
        call, = [i for i in md.disasm(target, x) if i.address == site]
        assert call.mnemonic == 'call' and call.bytes[0] == 0xe8
        assert site+5+struct.unpack('<i', call.bytes[1:])[0] == a
        result.append(dict(frame=frames[x], site=site, code=call.bytes.hex()))
    return result


def location(objects, ref):
    name = ref['symbol']
    e, s = objects[name]
    raw = constant(e, name)
    link, = relocations(e, e.get_section(s['st_shndx']).name)
    assert (link['offset'], link['kind'], link['addend']) == (0, 1, 0)
    path = constant(e, link['symbol'])
    addr = int(ref['destination'], 16)
    n, line, col = struct.unpack('<QII', read(addr+8, 16))
    target = read(slots[addr], n)
    path = path.removesuffix(b"\x00")
    assert struct.unpack('<QII', raw[8:]) == (len(path), line, col)
    assert path.endswith(b'/tokio-1.53.1/src/sync/mpsc/block.rs')
    assert target.endswith(b'/z_vendor/tokio/src/sync/mpsc/block.rs')
    assert (line, col) == (361, 36)
    return dict(target_path=target.decode(), source_suffix='tokio-1.53.1/src/sync/mpsc/block.rs',
                line=line, column=col, target_va=addr)


def measure(rep, units):
    base = Path('work/tokio-envelope-115')/rep/str(units)
    paths = [p for p in sorted(base.glob('driver.*.rcgu.o'))
             if p.name.startswith(('driver.stream.', 'driver.hyper-', 'driver.driver.'))]
    funcs, objects = defaultdict(list), {}
    with ExitStack() as stack:
        for p in paths:
            e = ELFFile(stack.enter_context(p.open('rb')))
            for s in e.get_section_by_name('.symtab').iter_symbols():
                if not s['st_size']:
                    continue
                if s['st_info']['type'] == 'STT_FUNC':
                    funcs[s.name].append((e, s))
                elif s.name.startswith('anon.'):
                    objects[s.name] = e, s
        sends = [pair for k, pairs in funcs.items() if k.startswith('_ZN5tokio4sync4mpsc4chan15Tx')
                 and '4send17h' in k for pair in pairs]
        drops = [pair for k, pairs in funcs.items() if 'UnboundedSender$LT$hyper..client..dispatch..Envelope' in k
                 and k.startswith('_ZN4core3ptr226drop_in_place') for pair in pairs]
        sizes = [[s['st_size'] for e, s in lst] for lst in (sends, drops)]
        if units == 4:
            assert set(sizes[0]) == {226} and set(sizes[1]) == {171, 213}, sizes
            return dict(extents=sizes), b''
        send, = sends
        drop, = [pair for pair in drops if pair[1]['st_size'] == 619]
        results, code = [], bytearray()
        for a, pair in [(SEND, send), (DROP, drop), (TWIN, send)]:
            body, r = inspect(*pair, a)
            assert r['relocation_qualified'] and r['lsda'] and len(r['relocations']) == 8
            r['callers'] = callers(a)
            r['controls'] = controls(r, body)
            refs = {f['offset']: f for f in r['relocations']}
            loc = refs[570 if a == DROP else 579]
            r['location'] = location(objects, loc)
            assert r['location']['target_va'] == (0x64009e8 if a == SEND else 0x6409380)
            targets = [int(f.get('relative', f['destination']), 16) for f in r['relocations']]
            end = [0x63f0a50, 0x1680cab]
            if a == DROP:
                assert targets == [0x2e8a390, 0x6355830, 0x141e251, 0x6409380, 0x1681da0, 0x2e8a390]+end
                assert refs[205]['symbol'] == refs[601]['symbol'] and '9drop_slow' in refs[205]['symbol']
                edge = refs[205]
            else:
                assert targets == [0x6355830, 0x64df568, 0x141e251, r['location']['target_va'],
                                   0x1681da0, 0x14d4620 if a == SEND else 0x16f1eb0]+end
                assert refs[428]['symbol'] == 'memmove' and 'Envelope' in refs[600]['symbol']
                edge = refs[600]
            helper, = funcs[edge['symbol']]
            _, r['helper'] = inspect(*helper, targets[5])
            if a == TWIN:
                assert r['helper']['extent_mismatch'] and r['helper']['source_length'] == 142
                assert r['helper']['end']-targets[5] == 101
                twin = r
            else:
                assert r['helper']['relocation_qualified']
                r['source_offset'] = len(code)
                results.append(r)
                code.extend(body)
        return dict(records=results, held=twin, extents=sizes), bytes(code)


def prior(row, wave, index):
    folder = Path('research/work-items/RE-002-i3929-harness-same-extent-'+wave)
    r = json.loads((folder/'census.json').read_bytes())['records'][index]
    start = r['start']
    assert start == row['start'] and r['target_body_sha256'] == row['target_body_sha256']
    offset = r['source_offset']
    n = row['end'] - start
    target = read(start, n, '.text')
    source = (folder/'bodies.bin').read_bytes()[offset:offset+n]
    assert digest(source) == r['source_body_sha256']
    trial = compare(source, target, r['relocations'])
    diff = trial['non_relocation_difference_offsets']
    if start == SEND:
        assert diff == [527, 528, 529, 530, 531, 532, 533, 535]
        assert target[527:536] == bytes.fromhex('31c949878d10010000')
        assert source[527:536] == bytes.fromhex('f04983a510010000fd')
    else:
        assert len(diff) == 21 and all((target[i], source[i]) == (0x24, 0x25) for i in diff)
    return dict(candidate=r['id'], versions=r['crate_versions'], differences=diff,
                raw_equal_bytes=trial['raw_equal_bytes'])


def main():
    print('Linux x86-64 node #115', SHA)
    doc, blob = measure('a', 16)
    assert (doc, blob) == measure('b', 16)
    control, empty = measure('a', 4)
    assert (control, empty) == measure('b', 4)
    doc['prior'] = [prior(doc['records'][0], 'wave3', 6), prior(doc['records'][1], 'census', 660)]
    doc.update(target_sha256=SHA, control=control, bodies_sha256=digest(blob))
    print('two builds', digest(blob), 'control', control)
    for r in [*doc['records'], doc['held']]:
        h = r['helper']
        print(hex(r['start']), r['source_length'], r['raw_equal_bytes'], r['controls'],
              hex(h['start']), h['source_length'], h['end']-h['start'], h.get('relocation_qualified'))
    for name, data in [('bodies.bin', blob), ('records.json', (json.dumps(doc, indent=1)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        else:
            assert not sys.argv[1:] and (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
