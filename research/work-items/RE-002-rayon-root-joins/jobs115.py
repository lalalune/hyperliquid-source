"""RE-002 #11387. Bind the two pairs of joins to their actual job callbacks. MIT."""
import argparse
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-rayon-stack-strides')
from jobs import CS, SHA, compare, describe, digest, frames, linked, read, rel32, slots, text
from folders import prior

HERE = Path(__file__).resolve().parent
# join, second join, execute, run_inline, bridge, cleanup from each join
GROUPS = [(0x35cce20, 0x3b8ab50, 0x3720eb0, 0x35c63f0, 0x3ebe3f0, 0x36ce180, 0x3cee7b0),
          (0x544b8c0, 0x59df570, 0x566cc50, 0x54477a0, 0x5b37320, 0x5621ea0, 0x5a3cb60)]
DROPS = [0x29e1530, 0x36ce180, 0x29e2930]
CASES = [a for g in GROUPS for a in g[:4]] + DROPS
CONTROL = '1.13.0'


def xrefs():
    links = []
    for a, site, dest in (
        (0x29f9300, 0x29f961b, 0x2957750), (0x29f9300, 0x29f93c9, 0x26e1660),
        (0x2957750, 0x2957907, 0x29f9300), (0x2957750, 0x2957c1d, DROPS[0]),
        (0x29552b0, 0x2955486, 0x29f8bc0), (0x29552b0, 0x29558a4, DROPS[2]),
        (0x29570e0, 0x29572b6, 0x29fb660), (0x29570e0, 0x29576d4, DROPS[2]),
        (0x3ebe3f0, 0x3ebe48b, 0x457ccb0), (0x3ebe3f0, 0x3ebe5de, 0x3b91fe0),
        (0x5b37320, 0x5b37597, 0x59ee6d0)):
        code = read(a, frames[a]['end']-a, '.text')
        i, = [i for i in CS.disasm(code, a) if i.address == site]
        assert i.bytes[0] == 0xe8 and i.size == 5 and rel32(a, code, site-a+1) == dest
        links.append(dict(start=a, end=frames[a]['end'], site=site, call=i.bytes.hex(),
                          destination=dest, callee_end=frames[dest]['end']))
    return links


def build(folder, version):
    with ExitStack() as stack:
        def load(p):
            return ELFFile(stack.enter_context(p.open('rb')))
        binary = load(folder/'bin')
        funcs = []
        for p in sorted(folder.glob('*.o')):
            obj = load(p)
            funcs.extend((obj, s) for s in obj.get_section_by_name('.symtab').iter_symbols()
                         if s['st_info']['type'] == 'STT_FUNC' and s['st_size'])

        def join(size):
            pair, = [p for p in funcs if 'join_context28' in p[1].name and p[1]['st_size'] == size]
            return pair

        def child(parent, off, token):
            obj, sym = parent
            r, = [r for r in text(obj, sym)[2] if r['offset'] == off]
            tag = r['symbol']
            assert token in tag and r['kind'] in (2, 4) and r['addend'] == -4
            pair, = [(o, s) for o, s in funcs if s.name == tag.removeprefix('.text.')
                     and (not tag.startswith('.text.') or o is obj)]
            pc, body = linked(binary, sym.name)
            addr = rel32(pc, body, off)
            assert addr in [s['st_value'] for s in binary.get_section_by_name('.symtab')
                            .get_symbol_by_name(pair[1].name)]
            return pair, addr

        first, second, chain = join(983), join(964), join(1250)
        queued = child(first, 264, '7execute')
        inline = child(first, 750, '10run_inline')
        bridge = child(first, 499, 'bridge_producer_consumer6helper')
        drop1 = child(first, 965, 'ZipProducer')
        drop2 = child(second, 946, 'ZipProducer')
        assert drop1[0][1].name == drop2[0][1].name and drop1[1] != drop2[1]
        assert child(second, 264, '7execute') == queued
        assert child(second, 731, '10run_inline') == inline
        for f, off in [(second, 496), (queued[0], 118), (inline[0], 100)]:
            assert child(f, off, '6helper') == bridge
        compact = child(chain, 1134, 'chain..Chain')
        sibling = child(join(1282), 1165, 'IterProducer')
        assert 'VisitError' in drop1[0][1].name and 'TryReduceConsumer' in drop1[0][1].name
        assert 'LinkedList' in compact[0][1].name and 'FilterMapConsumer' in compact[0][1].name
        assert queued[0][1]['st_size'] == (557 if version == CONTROL else 549)
        assert bridge[0][1]['st_size'] == 597
        leaf = child(bridge[0], 175, 'consume_iter')
        worker = text(*leaf[0])[1]
        assert worker == read(0x26e1660, frames[0x26e1660]['end']-0x26e1660, '.text')
        assert not text(*leaf[0])[2]

        def entry(pair):
            return pair, linked(binary, pair[1].name)[0]

        # Read the compiler-produced executable only as an ELF file.
        rela = {r['r_offset']: r['r_addend'] for r in
                binary.get_section_by_name('.rela.dyn').iter_relocations()
                if r['r_info_type'] == 8}

        def fetch(pc, size):
            sec, = [s for s in binary.iter_sections() if s.name in ('.text', '.rodata', '.data.rel.ro')
                    and 0 <= pc-s['sh_addr'] <= s.data_size-size]
            pos = pc-sec['sh_addr']
            return sec.data()[pos:pos+size]

        def data_field(ref, pc, linked_body):
            dst = int(ref['destination'], 16)
            loc = rel32(pc, linked_body, ref['offset'])
            if dst in frames:
                assert loc == queued[1]
                return
            msg = b'internal error: entered unreachable code'
            if dst in (0x79c43f, 0x928c8c):
                assert fetch(loc, len(msg)) == read(dst, len(msg)) == msg
                ref.update(literal=msg.decode())
                return
            n, line, col = struct.unpack('<QII', read(dst+8, 16))
            path = read(slots[dst], n).decode().split('/z_vendor/')[1]
            m, l, c = struct.unpack('<QII', fetch(loc+8, 16))
            crate, tail = path.split('/', 1)
            built = fetch(rela[loc], m).decode()
            assert built.endswith('/'+tail) and '/'+crate+'-' in built
            if version == CONTROL and path.endswith('sleep/counters.rs'):
                assert (l,c,line,col) == (254,9,258,9)
            else:
                assert (l,c) == (line,col)
            ref.update(path=path, target_position=[line,col], source_position=[l,c])

        rows, code, seen = [], bytearray(), {}

        def measure(a, source, expected):
            pair, pc = source
            row, body = describe(pair, a)
            row.update(version=version, linked=pc)
            if row.get('extent_mismatch'):
                assert version == CONTROL and a in [g[2] for g in GROUPS]
                row['control_hex'] = body.hex()
                return row
            assert row['relocation_qualified']
            refs = row['relocations']
            for off, dest in expected.items():
                edge, = [r for r in refs if r['offset'] == off]
                assert int(edge['destination'], 16) == dest
            if a in DROPS:
                assert [r.get('relative', r['destination']) for r in refs] == (
                    ['0x635de30']*(len(refs)-1)+['0x63f0a50'])
                row['prior'] = prior(a, read(a, len(body)))
            placed = fetch(pc, len(body))
            row['linked_fixed_differences'] = compare(body, placed, refs)['non_relocation_difference_offsets']
            assert not row['linked_fixed_differences']
            for ref in refs:
                if ref['kind'] == 2:
                    data_field(ref, pc, placed)
                if ref['kind'] == 4:
                    assert int(ref['destination'], 16) in frames or ref['destination'] == '0x63f0a50'
                if ref['kind'] == 9:
                    assert 'relative' in ref or (ref['symbol'], ref['destination']) == ('memcpy', '0x64df508')
            if body not in seen:
                seen[body] = len(code)
                code.extend(body)
            row['source_offset'] = seen[body]
            return row

        for j, k, q, i, b, d, e in GROUPS:
            rows.extend([measure(j, entry(first), {264:q, 499:b, 750:i, 965:d}),
                         measure(k, entry(second), {264:q, 496:b, 731:i, 946:e}),
                         measure(q, queued, {118:b}), measure(i, inline, {100:b})])
        rows.extend(measure(a, d, {}) for a, d in zip(DROPS, [drop1, drop1, compact], strict=True))
        witnesses = [measure(a, d, {}) for a, d in [(0x3cee7b0,drop2), (0x5621ea0,drop1), (0x5a3cb60,drop2)]]
        assert len(seen) == (5 if version == CONTROL else 6)
        other = text(*sibling[0])
        negative = compare(other[1], read(DROPS[2], 302), other[2])
        assert len(negative['non_relocation_difference_offsets']) == 48
        return dict(records=rows, witnesses=witnesses, sibling=negative,
                    bridge=dict(linked=bridge[1], length=597, sha256=digest(text(*bridge[0])[1])),
                    serial=dict(linked=leaf[1], target=0x26e1660, length=len(worker), sha256=digest(worker))), code


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('roots', type=Path, nargs=2)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert args.roots[0].resolve() != args.roots[1].resolve()
    results = []
    for version in ['1.12.1', CONTROL]:
        a, b = [build(p/version, version) for p in args.roots]
        assert a == b
        doc, code = a
        results.append(a)
        for row in doc['records']:
            print(version, hex(row['start']), row['source_length'], row['end']-row['start'],
                  row.get('raw_equal_bytes'), row.get('equal_non_relocation_bytes'),
                  len(row['relocations']), len(row.get('lsda',''))//2)
    (doc, code), (control, alt) = results
    assert [r['start'] for r in doc['records']] == CASES
    for row, other in zip(doc['records'], control['records'], strict=True):
        assert row['start'] == other['start']
        if other.get('extent_mismatch'):
            assert row['source_length'] == 549 and other['source_length'] == 557
        else:
            assert row['source_body_sha256'] == other['source_body_sha256']
    doc.update(target_sha256=SHA, xrefs=xrefs(), control=control)
    for name, data in [('bodies.bin', code), ('control.bin', alt),
                       ('records.json', (json.dumps(doc, indent=1)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(data)
        else:
            assert (HERE/name).read_bytes() == data


if __name__ == '__main__':
    main()
