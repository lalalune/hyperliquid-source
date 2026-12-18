"""Hyper ClientTask::poll and the actual h2 is_end_stream definition it calls."""
from pathlib import Path
import json
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-read-cleanup')
from verify import SHA, bindings, compare, digest, frames, read, relocations, slots, text
from check import constant

HERE = Path(__file__).resolve().parent
POLL = 0x15cd520
EOS = 0x1799030
PROBE = 'hl_hf_probe-'
BUILDS = {8: '39077cd9e1074691', 4: '44fa219b8951aa56'}


def unwind(elf, section, size):
    refs = {r['offset']: r['symbol'] for r in relocations(elf, '.eh_frame')}
    p, = [p for p, label in refs.items() if label == section]
    eh = elf.get_section_by_name('.eh_frame').data()
    assert struct.unpack_from('<IB', eh, p+4) == (size, 4)
    table = refs[p+9]
    assert not elf.get_section_by_name('.rela'+table)
    end = p-4 + struct.unpack_from('<I', eh, p-8)[0]
    return eh[p+13:end], elf.get_section_by_name(table).data()


def inspect(folder, units):
    out = {}
    prefix = PROBE + BUILDS[units]
    paths = sorted(Path('work', folder, 'release/deps').glob(prefix+'.*.rcgu.o'))
    for path in paths:
        if '.hl_hf_probe.' not in path.name and '.h2-' not in path.name:
            continue
        with path.open('rb') as f:
            if f.read(4) != b'\x7fELF':
                continue
            elf = ELFFile(f)
            for s in elf.get_section_by_name('.symtab').iter_symbols():
                if not s['st_size'] or s['st_info']['type'] != 'STT_FUNC':
                    continue
                if 'ClientTask$LT$B$GT$' in s.name and 'Future$GT$4poll17h' in s.name:
                    a = POLL
                elif '13is_end_stream17h' in s.name and s['st_size'] == 488:
                    a = EOS
                else:
                    continue
                assert a not in out
                sec, body, fields = text(elf, s)
                assert all(r['kind'] in (2, 4, 9) and body[r['offset']:r['offset']+4] == bytes(4)
                           for r in fields)
                cfi, lsda = unwind(elf, sec, len(body))
                literals, jump = {}, []
                if a == POLL and units == 8:
                    for r in fields:
                        if r['kind'] != 2:
                            continue
                        if r['symbol'] == '.rodata.'+s.name:
                            jump = list(relocations(elf, r['symbol']))
                            assert all(x['symbol'] == sec for x in jump)
                        elif r['offset'] != 4237:  # Tokio location in another object
                            literals[r['offset']] = constant(elf, r['symbol'])
                out[a] = s.name, body, fields, cfi, lsda, literals, jump
    assert out.keys() == {POLL, EOS}
    return out


def check_data(edges, literals, jump):
    assert len(jump) == 8
    bases = [e for e in edges if e['offset'] in (356, 817)]
    assert [(e['destination'], e['addend']) for e in bases] == [('0x469044', -4), ('0x469044', 12)]
    for i, r in enumerate(jump):
        assert r['kind'] == 2 and r['offset'] == 4*i
        pos = 0x469044 + 4*i
        dest = pos + struct.unpack('<i', read(pos, 4, '.rodata'))[0]
        assert dest == POLL+r['addend']
        r['case_va'] = hex(dest - i%4*4)
    seen = []
    for e in edges:
        i = e['offset']
        if i not in literals:
            continue
        value = literals[i]
        d = int(e['destination'], 16)
        if d in slots:
            n, line, col = struct.unpack('<QII', read(d+8, 16))
            assert read(slots[d], n) == b'z_forks/hyper-fork/src/proto/h2/client.rs'
            assert struct.unpack_from('<II', value, 16) == (line, col)
            seen.append((line, col))
            e.update(line=line, column=col)
        elif d == 0x6400370:
            assert len(value) == 32 and read(d, 32) == value and slots[d+24] in frames
            e['method_va'] = hex(slots[d+24])
        else:
            assert value and read(d, len(value), '.rodata') == value
            e['literal_hex'] = value.hex()
    assert len(seen) == 6
    print('client.rs', seen, 'jump destinations', [r['case_va'] for r in jump])


def main():
    builds = {}
    for count in BUILDS:
        first = inspect('i11forkbuild', count)
        assert first == inspect('i11repeatbuild', count)
        builds[count] = first
    rows = []
    for a in (POLL, EOS):
        frame = frames[a]
        n = frame['end']-a
        target = read(a, n, '.text')
        symbol, body, fields, cfi, lsda, literals, jump = builds[8][a]
        alt, negative, refs = builds[4][a][:3]
        assert len(body) == n == len(negative)
        positive = compare(body, target, fields)
        control = compare(negative, target, refs)
        assert positive['relocation_qualified']
        for wrong in (bytes([target[0]^1])+target[1:], read(a+1, n, '.text')):
            assert not compare(body, wrong, fields)['relocation_qualified']
        assert not compare(body, target, fields[1:])['relocation_qualified']
        fde = frame['fde']
        eh = read(fde, int.from_bytes(read(fde, 4), 'little')+4, '.eh_frame')
        assert eh[16] == 4 and cfi.rstrip(b'\0') == eh[21:].rstrip(b'\0')
        assert lsda and lsda == read(frame['lsda'], len(lsda))
        edges = bindings(a, target, fields)
        if a == POLL:
            assert n == 4959 and len(control['non_relocation_difference_offsets']) == 297
            assert digest(negative) == '34929703eaee488b997d97e6b49d07b7bbbf44ce7a3b8532635283f5fc0218e7'
            assert body[892:897] == bytes.fromhex('e800000000')
            assert negative[892:898] == bytes.fromhex('ff1500000000')
            call, = [e for e in edges if e['offset'] == 893]
            other, = [r for r in refs if r['offset'] == 894]
            assert call['kind'] == 4 and call['destination'] == hex(EOS) and call['symbol'] == builds[8][EOS][0]
            assert other['kind'] == 9 and other['symbol'] == builds[4][EOS][0]
            check_data(edges, literals, jump)
        else:
            assert n == 488 and body == negative and control['relocation_qualified']
            assert 'OpaqueStreamRef' in symbol and 'RecvStream' in alt
            loc, = [e for e in edges if e['offset'] == 310]
            addr = int(loc['destination'], 16)
            size, line, col = struct.unpack('<QII', read(addr+8, 16))
            assert read(slots[addr], size).endswith(b'z_vendor/h2/src/proto/streams/streams.rs')
            assert (line, col) == (1310, 40)
            loc.update(line=line, column=col)
        print(hex(a), n, 'raw', positive['raw_equal_bytes'], 'fixed', positive['non_relocation_bytes'],
              'fields', len(fields), 'LSDA', len(lsda), 'control raw', control['raw_equal_bytes'],
              'control fixed differences', len(control['non_relocation_difference_offsets']))
        rows.append(dict(start=a, end=a+n, source_offset=0, frame=frame, symbol=symbol, target_body_sha256=digest(target),
                         source_body_sha256=digest(body), object_cfi=cfi.hex(), target_cfi=eh[21:].hex(),
                         lsda=lsda.hex(), relocations=edges, jump=jump, **positive,
                         control=dict(symbol=alt, source_sha256=digest(negative), relocations=refs, **control)))
    doc = dict(target_sha256=SHA, records=rows)
    for path, data in [(HERE/'records.json', (json.dumps(doc, indent=1)+'\n').encode()),
                       (HERE/'poll.bin', builds[8][POLL][1]), (HERE/'eos.bin', builds[8][EOS][1])]:
        if sys.argv[1:] == ['--write']:
            path.write_bytes(data)
        else:
            assert not sys.argv[1:] and path.read_bytes() == data


if __name__ == '__main__':
    main()
