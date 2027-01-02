"""Hyper BodyWrite with and without server support, unlinked objects only."""
from pathlib import Path
import json
import struct
import sys
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h2-client-eos')
from poll import SHA, bindings, compare, constant, digest, frames, read, relocations, slots, text, unwind

HERE = Path(__file__).resolve().parent
VA = 0x1741830
TWIN = 0x2cc9fe0


def build(folder, key):
    hits = []
    for p in sorted(Path('work', folder, 'release/deps').glob('hl_hf_probe-'+key+'.hl_hf_probe.*.rcgu.o')):
        if p.name.count('.') != 5:
            continue
        with p.open('rb') as fp:
            elf = ELFFile(fp)
            syms = elf.get_section_by_name('.symtab')
            for s in syms.iter_symbols():
                if s['st_size'] != 396 or not s.name.startswith('_ZN5hyper5error5Error14new_body_write17h'):
                    continue
                sec, body, fields = text(elf, s)
                cfi, lsda = unwind(elf, sec, len(body))
                assert all(r['kind'] in (2, 4, 9) and body[r['offset']:r['offset']+4] == bytes(4)
                           for r in fields)
                labels = {r['offset']: r['symbol'] for r in fields}
                assert labels[212] == labels[324] and labels[343] == labels[378]
                vt, = syms.get_symbol_by_name(labels[212])
                table = constant(elf, vt.name)
                section = elf.get_section(vt['st_shndx'])
                assert vt['st_value'] == 0 and section.data() == table
                methods = list(relocations(elf, section.name))
                children = {}
                for off in (343, 353):
                    helper, = syms.get_symbol_by_name(labels[off])
                    children[off] = text(elf, helper)[1:]
                hits.append((s.name, body, fields, cfi, lsda, table, methods, children))
    hit, = hits
    return hit


def inspect(edges, table, methods, children):
    calls = {r['offset']: int(r['destination'], 16) for r in edges}
    assert calls[212] == calls[324] == 0x640e738
    assert calls[343] == calls[378] == 0x1740d30 and calls[353] == 0x1740f20
    assert len(table) == 88 and read(calls[212], 88) == table
    assert struct.unpack_from('<QQ', table, 8) == (40, 8)
    assert [r['offset'] for r in methods] == [0, 24, 32, 40, 48, 56, 64, 72, 80]
    for method in methods:
        assert method['kind'] == 1 and method['addend'] == 0
        dest = slots[calls[212]+method['offset']]
        method['destination'] = hex(dest)
        if method['offset'] == 40:
            assert dest == 0x640e718
        else:
            method['end'] = frames[dest]['end']
    assert methods[0]['destination'] == hex(calls[343])
    edge, = [e for e in edges if e['offset'] == 343]
    assert methods[0]['symbol'] == edge['symbol']
    results = []
    for off, (b, rels) in children.items():
        a = calls[off]
        assert frames[a]['end'] == a+len(b)
        t = read(a, len(b), '.text')
        result = compare(b, t, rels)
        assert result['relocation_qualified']
        print('drop', hex(a), len(b), 'raw', result['raw_equal_bytes'], 'fixed', result['non_relocation_bytes'])
        results.append(dict(start=a, end=a+len(b), source_sha256=digest(b), target_sha256=digest(t),
                            relocations=bindings(a, t, rels), **result))
    return results


def main():
    variants = []
    for key in ('39077cd9e1074691', 'da96be7edcbfe887'):
        first = build('i11forkbuild', key)
        assert first == build('i11repeatbuild', key)
        variants.append(first)
    name, body, fields, cfi, lsda, table, methods, children = variants[0]
    alt, negative, refs = variants[1][:3]
    n = len(body)
    assert len(negative) == n == 396 and frames[VA]['end'] == VA+n
    target = read(VA, n, '.text')
    result = compare(body, target, fields)
    control = compare(negative, target, refs)
    assert result['relocation_qualified'] and control['non_relocation_difference_offsets'] == [49]
    assert body[46:50] == bytes.fromhex('c640100c') and negative[46:50] == bytes.fromhex('c6401009')
    assert digest(negative) == '0fdfc9ed1c48a88a7dba3bd771d20d1d55fa68f3a5bc9f2d82d012f3097ab4e1'
    for wrong in (read(VA+1, n, '.text'), bytes([target[0]^1])+target[1:]):
        assert not compare(body, wrong, fields)['relocation_qualified']
    assert not compare(body, target, fields[1:])['relocation_qualified']
    fde = frames[VA]['fde']
    eh = read(fde, int.from_bytes(read(fde, 4), 'little')+4, '.eh_frame')
    assert eh[16] == 4 and eh[21:].rstrip(b'\0') == cfi.rstrip(b'\0')
    assert lsda and read(frames[VA]['lsda'], len(lsda)) == lsda
    edges = bindings(VA, target, fields)
    helpers = inspect(edges, table, methods, children)
    print(hex(VA), n, 'raw', result['raw_equal_bytes'], 'fixed', result['non_relocation_bytes'],
          'RELA', len(fields), 'LSDA', len(lsda), 'server', body[49], 'no server', negative[49])
    assert frames[TWIN]['end'] == TWIN+n
    other = read(TWIN, n, '.text')
    match = compare(body, other, fields)
    twin = bindings(TWIN, other, fields)
    assert match['relocation_qualified']
    assert [e['destination'] for e in twin if e['offset'] in (212, 343, 353)] == [
        '0x644e8e8', '0x2c94ec0', '0x2c95c80']
    print(hex(TWIN), 'different table and cleanup destinations, excluded')
    record = dict(start=VA, end=VA+n, frame=frames[VA], source_offset=0, symbol=name,
                  source_body_sha256=digest(body), target_body_sha256=digest(target),
                  relocations=edges, object_cfi=cfi.hex(), target_cfi=eh[21:].hex(), lsda=lsda.hex(),
                  table=table.hex(), methods=methods, helpers=helpers, **result,
                  control=dict(symbol=alt, source_sha256=digest(negative), relocations=refs, **control))
    doc = dict(target_sha256=SHA, records=[record],
               excluded=dict(start=TWIN, end=TWIN+n, target_body_sha256=digest(other), relocations=twin, **match))
    for path, data in [(HERE/'records.json', (json.dumps(doc, indent=1)+'\n').encode()),
                       (HERE/'write.bin', body)]:
        if sys.argv[1:] == ['--write']:
            path.write_bytes(data)
        else:
            assert not sys.argv[1:] and path.read_bytes() == data


if __name__ == '__main__':
    main()
