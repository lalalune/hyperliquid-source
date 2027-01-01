"""Rebuild the comparisons from saved ThinLTO objects. No linking or execution."""
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

BASE = Path('research/work-items/RE-002-h1-read-cleanup')
sys.path.insert(0, str(BASE))
from verify import SHA, bindings, compare, digest, frames, read, relocations, slots, text
from check import constant

HERE = Path(__file__).resolve().parent
CASES = {
    0x172a5d0: ('force_io_read', 431, 408, 428, 13),
    0x172c7e0: ('poll_drain_or_close_read', 438, 352, 755, 17),
}


def extract(elf, sym):
    section, body, fields = text(elf, sym)
    assert all(f['kind'] in (2, 4, 9) and body[f['offset']:f['offset']+4] == bytes(4)
               for f in fields)
    eh = elf.get_section_by_name('.eh_frame').data()
    refs = {r['offset']: r['symbol'] for r in relocations(elf, '.eh_frame')}
    pos, = [p for p, label in refs.items() if label == section]
    extent, aug = struct.unpack_from('<IB', eh, pos+4)
    assert extent == len(body) and aug in (0, 4)
    end = pos - 4 + struct.unpack_from('<I', eh, pos-8)[0]
    lsda = b''
    if aug:
        name = refs[pos+9]
        assert not elf.get_section_by_name('.rela'+name)
        lsda = elf.get_section_by_name(name).data()
        assert lsda
    data = {f['offset']: constant(elf, f['symbol']) for f in fields if f['kind'] == 2}
    return sym.name, body, fields, eh[pos+9+aug:end], lsda, data


def build(folder, count):
    groups = {}
    for p in Path('work', folder, 'release/deps').glob('hl_hf_probe-*.hl_hf_probe.*.rcgu.o'):
        if p.name.count('.') == 5 and p.read_bytes()[:4] == b'\x7fELF':
            groups.setdefault(p.name.split('.')[0], []).append(p)
    paths, = [ps for ps in groups.values() if len(ps) == count]
    candidates = {a: [] for a in CASES}
    helpers = {}
    for p in sorted(paths):
        with p.open('rb') as fp:
            elf = ELFFile(fp)
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if not s['st_size'] or s['st_info']['type'] != 'STT_FUNC':
                    continue
                if 'drop_in_place$LT$std..io..error..Error' in s.name or '14poll_read_body17h' in s.name \
                        or '17poll_read_from_io17h' in s.name:
                    helpers[s.name] = text(elf, s)[1:]
                for a, (role, n, *_) in CASES.items():
                    if role+'17h' in s.name and s['st_size'] == n:
                        candidates[a].append(extract(elf, s))
    assert [len(v) for v in candidates.values()] == [3, 1]
    return candidates, helpers


def select(items, target, differences):
    fits, others = [], []
    for item in items:
        name, body, fields = item[:3]
        result = compare(body, target, fields)
        if result['non_relocation_difference_offsets'] == differences:
            fits.append((item, result))
        else:
            assert not result['relocation_qualified']
            others.append(dict(symbol=name, sha256=digest(body), **result))
    winner, = fits
    return *winner, others


def trace(edges, data, line, column):
    locations = [(e['line'], e['column']) for e in edges if 'line' in e]
    assert locations == [(line, column)]
    sites = [int(e.get('relative', e['destination']), 16) for e in edges if '__CALLSITE' in e['symbol']]
    assert len(sites) == 2 and sites[0] == sites[1]
    site = sites[0]
    meta = slots[site]
    event = f'event z_forks/hyper-fork/src/proto/h1/conn.rs:{line}'
    assert slots[meta+64] == site and read(slots[meta+16], len(event)) == event.encode()
    assert int.from_bytes(read(meta+12, 4), 'little') == line
    for e in edges:
        if e['kind'] != 2:
            continue
        dest = int(e['destination'], 16)
        value = data[e['offset']]
        if 'line' in e:
            assert struct.unpack_from('<II', value, 16) == (line, column)
        elif dest == 0x640d770:
            assert len(value) == 32 and read(dest, 32) == value
            assert slots[dest+24] == 0x5d00090 and slots[dest+24] in frames
            e['method_va'] = hex(slots[dest+24])
        else:
            assert value and read(dest, len(value), '.rodata') == value
            e['literal_hex'] = value.hex()
    return dict(site=hex(site), metadata=hex(meta), event=event)


def main():
    builds = {}
    for count in (4, 8):
        first = build('ha', count)
        assert first == build('hb', count)
        builds[count] = first
    inputs, helpers = builds[8]
    rows, code = [], bytearray()
    for a, (role, n, off, line, col) in CASES.items():
        frame = frames[a]
        assert frame['end'] == a+n
        target = read(a, n, '.text')
        item, result, rejected = select(inputs[a], target, [])
        control, negative, other = select(builds[4][0][a], target, [off])
        name, body, fields, cfi, lsda, data = item
        assert result['relocation_qualified'] and not negative['relocation_qualified']
        assert body[off] == 0x8d and control[1][off] == 0x8b
        assert body[:off]+body[off+1:] == control[1][:off]+control[1][off+1:]
        for wrong in (read(a+1, n, '.text'), bytes([target[0]^1])+target[1:]):
            assert not compare(body, wrong, fields)['relocation_qualified']
        assert not compare(body, target, fields[1:])['relocation_qualified']
        fde = frame['fde']
        raw = read(fde, int.from_bytes(read(fde, 4), 'little')+4, '.eh_frame')
        assert raw[16] == (4 if lsda else 0)
        target_cfi = raw[17+raw[16]:]
        assert target_cfi.rstrip(b'\0') == cfi.rstrip(b'\0')
        assert bool(lsda) == (frame['lsda'] is not None)
        if lsda:
            assert read(frame['lsda'], len(lsda)) == lsda
        edges = bindings(a, target, fields)
        info = trace(edges, data, line, col)
        call, = [e for e in edges if e['offset'] == off+5]
        assert call['destination'] == '0x17263b0' and target[off+4] == 0xe8
        drop, refs = helpers[call['symbol']]
        assert 'drop_in_place$LT$std..io..error..Error' in call['symbol']
        assert len(drop) == 173 and frames[0x17263b0]['end']-0x17263b0 == 209
        if a == 0x172a5d0:
            child = edges[0]
            assert child['offset'] == 21 and child['destination'] == '0x175bc10'
            linked, rels = helpers[child['symbol']]
            census = BASE.parent/'RE-002-i3929-hyper-fork-tls-tracing-log-census'
            prior, = [r for r in json.loads((census/'census.json').read_bytes())['records']
                      if r['start'] == 0x175bc10]
            assert frames[0x175bc10]['end'] == 0x175bc10 + len(linked) and len(linked) == 969
            assert digest(linked) == prior['source_body_sha256']
            assert [dict(offset=r['offset'], kind=r['kind'], addend=r['addend'], width=4)
                    for r in rels] == prior['relocations']
            assert compare(linked, read(0x175bc10, len(linked)), rels)['relocation_qualified']
            print('poll_read_from_io', hex(0x175bc10), len(linked), len(rels), digest(linked))
        if a == 0x172c7e0:
            child = edges[0]
            assert child['offset'] == 26 and child['destination'] == '0x172aad0'
            linked, rels = helpers[child['symbol']]
            prior, = [r for r in json.loads((BASE/'records.json').read_bytes())['records']
                      if r['start'] == 0x172aad0]
            assert prior['symbol'] == child['symbol'] and digest(linked) == prior['source_body_sha256']
            assert len(linked) == 2009 and bindings(0x172aad0, read(0x172aad0, 2009), rels) == prior['relocations']
            child['source_sha256'] = digest(linked)
        print(hex(a), role, n, 'raw', result['raw_equal_bytes'], 'fixed', result['non_relocation_bytes'],
              'fields', len(fields), 'LSDA', len(lsda), 'control', off, 'drop', len(drop), 209, info['event'])
        rows.append(dict(start=a, end=a+n, role=role, symbol=name, frame=frame, object_cfi=cfi.hex(),
                         target_cfi=target_cfi.hex(), lsda=lsda.hex(), target_body_sha256=digest(target),
                         source_offset=len(code), source_body_sha256=digest(body), relocations=edges,
                         drop_sha256=digest(drop), drop_fields=refs, tracing=info, rejected=rejected,
                         control=dict(symbol=control[0], source_sha256=digest(control[1]),
                                      relocations=control[2], rejected=other, **negative), **result))
        code.extend(body)
    a = 0x2afe950
    n = frames[a]['end']-a
    target = read(a, n, '.text')
    fields = [{k: e[k] for k in ("offset", "kind", "symbol", "addend")} for e in rows[0]["relocations"]]
    twin = compare(code[:n], target, fields)
    edges = bindings(a, target, fields)
    assert twin['relocation_qualified'] and any(e['offset']==413 and e['destination']=='0x2ab0780' for e in edges)
    print(hex(a), 'same body, different cleanup call, excluded')
    doc = dict(target_sha256=SHA, records=rows,
               excluded=dict(start=a, end=a+n, target_sha256=digest(target), relocations=edges, **twin))
    for path, data in [(HERE/'records.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()), (HERE/'bodies.bin', code)]:
        if sys.argv[1:] == ['--write']:
            path.write_bytes(data)
        else:
            assert not sys.argv[1:] and path.read_bytes() == data


if __name__ == '__main__':
    main()
