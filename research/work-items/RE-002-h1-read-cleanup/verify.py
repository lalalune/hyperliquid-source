"""Compare H1 read paths against #115, including their unwind-only changes."""
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-hyper-config-map')
from check import SHA, compare, digest, frames, read, relocations, slots, text

HERE = Path(__file__).resolve().parent
PAIR = {0x172a140: ('maybe_notify', 1153, 1130), 0x172aad0: ('poll_read_body', 2009, 1958)}


def objects(base, count):
    root = Path('work', base, 'release/deps')
    paths = {}
    for p in root.glob('hl_hf_probe-*.hl_hf_probe.*.rcgu.o'):
        if p.name.count(".") != 5 or p.read_bytes()[:4] != b"\x7fELF":
            continue
        paths.setdefault(p.name.split('.')[0], []).append(p)
    group, = [ps for ps in paths.values() if len(ps) == count]
    callers, drops = {}, {}
    for path in sorted(group):
        with path.open('rb') as fh:
            elf = ELFFile(fh)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if not sym['st_size'] or sym['st_info']['type'] != 'STT_FUNC':
                    continue
                if 'drop_in_place' in sym.name and 'std..io..error..Error' in sym.name:
                    drops[sym.name] = text(elf, sym)[1:]
                for a, (role, size, _) in PAIR.items():
                    if role+'17h' not in sym.name or sym['st_size'] != size:
                        continue
                    sec, body, rels = text(elf, sym)
                    refs = list(relocations(elf, '.eh_frame'))
                    i, = [j for j, r in enumerate(refs) if r['symbol'] == sec]
                    pos = refs[i]['offset']
                    raw = elf.get_section_by_name('.eh_frame').data()
                    assert struct.unpack_from('<IB', raw, pos+4) == (size, 4)
                    assert refs[i+1]['offset'] == pos+9
                    cfi = raw[pos+13:pos-4+struct.unpack_from('<I', raw, pos-8)[0]]
                    table = elf.get_section_by_name(refs[i+1]['symbol'])
                    assert not elf.get_section_by_name('.rela'+table.name)
                    assert a not in callers
                    callers[a] = sym.name, body, rels, cfi, table.data()
    assert callers.keys() == PAIR.keys()
    return callers, drops


def bindings(a, target, rels):
    result = []
    for r in rels:
        i = r['offset']
        assert 0 <= i <= len(target) - 4, 'relocation offset outside target'
        assert r['kind'] in (2, 4, 9)
        base = a+i+struct.unpack_from('<i', target, i)[0]-r['addend']
        row = dict(r, destination=hex(base))
        if r['kind'] == 9 and base in slots:
            row['relative'] = hex(slots[base])
        if base in frames:
            row['callee_end'] = frames[base]['end']
        if base in slots and r['kind'] == 2:
            n, line, col = struct.unpack('<QII', read(base+8, 16))
            if n == 39 and read(slots[base], n) == b'z_forks/hyper-fork/src/proto/h1/conn.rs':
                row.update(path=hex(slots[base]), line=line, column=col)
        result.append(row)
    return result


def main():
    outputs = {}
    for count in [4, 8]:
        first, second = [objects(d, count) for d in ('ha', 'hb')]
        assert first == second
        outputs[count] = first
    rows, code = [], bytearray()
    for a, (role, n, off) in PAIR.items():
        frame = frames[a]
        assert frame['end'] == a+n
        target = read(a, n, '.text')
        name, body, rels, cfi, lsda = outputs[8][0][a]
        alt, negative, bad_rels, _, _ = outputs[4][0][a]
        result = compare(body, target, rels)
        control = compare(negative, target, bad_rels)
        assert result['relocation_qualified'] and control['non_relocation_difference_offsets'] == [off]
        assert body[off] == 0x8d and negative[off] == 0x8b
        assert body[:off]+body[off+1:] == negative[:off]+negative[off+1:]
        assert target[off-1:off+4] == bytes([0x48,0x8d,0x7c,0x24,0x10 if off == 1130 else 0x78])
        for wrong in (read(a+1, n, '.text'), bytes([target[0]^1])+target[1:]):
            assert not compare(body, wrong, rels)['relocation_qualified']
        fde = frame['fde']
        raw = read(fde, int.from_bytes(read(fde, 4), 'little')+4, '.eh_frame')
        assert raw[16] == 4 and raw[21:].rstrip(b'\0') == cfi.rstrip(b'\0')
        assert read(frame['lsda'], len(lsda)) == lsda
        edges = bindings(a, target, rels)
        call, = [r for r in edges if r['offset'] == off+5]
        assert call['destination'] == '0x17263b0' and target[off+4] == 0xe8
        drop, fields = outputs[8][1][call['symbol']]
        assert 'drop_in_place$LT$std..io..error..Error' in call['symbol']
        helper = dict(symbol=call['symbol'], source_sha256=digest(drop), relocations=fields,
                      source_size=len(drop), start=0x17263b0, target_size=frames[0x17263b0]['end']-0x17263b0)
        locations = [(r['line'],r['column']) for r in edges if 'line' in r]
        assert ((457,29) in locations if off == 1130 else {(293,29),(303,29)} <= set(locations))
        print(hex(a), role, n, 'raw', result['raw_equal_bytes'], 'fixed', result['non_relocation_bytes'],
              'fields',len(rels),'LSDA',len(lsda),'control',off,'drop',len(drop),helper['target_size'],locations)
        rows.append(dict(start=a, end=a+n, role=role, symbol=name, frame=frame, object_cfi=cfi.hex(),
                         target_cfi=raw[21:].hex(), lsda=lsda.hex(), target_body_sha256=digest(target),
                         source_offset=len(code), source_body_sha256=digest(body), relocations=edges,
                         helper=helper, control=dict(symbol=alt, source_sha256=digest(negative),
                         relocations=bad_rels, **control), **result))
        code.extend(body)
    a = 0x2afe4c0
    n = frames[a]['end']-a
    _, body, rels, _, _ = outputs[8][0][0x172a140]
    target = read(a, n, '.text')
    twin = compare(body, target, rels)
    edges = bindings(a, target, rels)
    assert twin['relocation_qualified'] and any(r['offset']==1135 and r['destination']=='0x2ab0780' for r in edges)
    print(hex(a), 'same body, different cleanup call, excluded')
    doc = dict(target_sha256=SHA, records=rows,
               excluded=dict(start=a, end=a+n, target_sha256=digest(target), relocations=edges, **twin))
    for path, data in [(HERE/'records.json',(json.dumps(doc,indent=1)+'\n').encode()), (HERE/'bodies.bin',code)]:
        if sys.argv[1:] == ['--write']:
            path.write_bytes(data)
        else:
            assert not sys.argv[1:] and path.read_bytes() == data


if __name__ == '__main__':
    main()
