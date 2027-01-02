"""Compare the fork probe's HTTP/1 reader and its actual object references."""
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h2-client-eos')
from poll import SHA, bindings, compare, constant, digest, frames, read, relocations, slots, text, unwind

HERE = Path(__file__).resolve().parent
READER = 0x14dc5d0
KEY = '604be8d24094a0a9'
CHILDREN = {67: 0x15c3480, 1616: 0x14dcf10, 1627: 0x14dbf90, 1716: 0x14e28d0,
            1777: 0x14cac50, 1945: 0x14d4470, 1960: 0x14d4f60}


def inspect(elf, symbol, a):
    sec, body, fields = text(elf, symbol)
    assert all(r['kind'] in (2, 4, 9) and body[r['offset']:r['offset']+4] == bytes(4)
               for r in fields)
    frame = frames[a]
    n = frame['end'] - a
    target = read(a, n, '.text')
    row = dict(start=a, end=a+n, symbol=symbol.name, frame=frame, source_length=len(body),
               source_body_sha256=digest(body), target_body_sha256=digest(target))
    if len(body) != n:
        return body, dict(row, relocations=fields, extent_mismatch=True)
    result = compare(body, target, fields)
    row.update(result, relocations=bindings(a, target, fields))
    if not result['relocation_qualified']:
        return body, row
    assert not compare(body, target, fields[1:])['relocation_qualified']
    for bad in (read(a+1, n, '.text'), bytes([target[0]^1])+target[1:]):
        assert not compare(body, bad, fields)['relocation_qualified']
    addr = frame['fde']
    raw = read(addr, int.from_bytes(read(addr, 4), 'little')+4, '.eh_frame')
    if frame['lsda'] is None:
        r, = [r for r in relocations(elf, '.eh_frame') if r['symbol'] == sec]
        i = r['offset']
        eh = elf.get_section_by_name('.eh_frame').data()
        assert struct.unpack_from('<IB', eh, i+4) == (n, 0) and raw[16] == 0
        cfi = eh[i+9:i-4+struct.unpack_from('<I', eh, i-8)[0]]
        lsda = b''
    else:
        cfi, lsda = unwind(elf, sec, n)
        assert raw[16] == 4 and lsda == read(frame['lsda'], len(lsda))
    target_cfi = raw[17+raw[16]:]
    assert cfi.rstrip(b'\0') == target_cfi.rstrip(b'\0')
    return body, dict(row, object_cfi=cfi.hex(), target_cfi=target_cfi.hex(), lsda=lsda.hex())


def data_refs(elf, fields):
    lines, events = [], set()
    for r in fields:
        label = r['symbol']
        addr = int(r['destination'], 16)
        if '__CALLSITE' in label:
            site = slots[addr]
            meta = slots[site]
            assert slots[meta+64] == site
            line = int.from_bytes(read(meta+12, 4), 'little')
            msg = f'event z_forks/hyper-fork/src/proto/h1/conn.rs:{line}'
            assert read(slots[meta+16], len(msg)) == msg.encode()
            r.update(metadata=hex(meta), event=msg)
            events.add(line)
        elif r['kind'] == 2 and not label.startswith('.text.'):
            val = constant(elf, label)
            if 'line' in r:
                assert struct.unpack_from('<II', val, 16) == (r['line'], r['column'])
                assert struct.unpack_from('<Q', val, 8)[0] == len('hyper-fork/src/proto/h1/conn.rs')
                lines.append((r['line'], r['column']))
                continue
            assert val and read(addr, len(val)) == val
            r['data_hex'] = val.hex()
            if addr == 0x63fa5a0:
                sym, = elf.get_section_by_name('.symtab').get_symbol_by_name(label)
                method, = relocations(elf, elf.get_section(sym['st_shndx']).name)
                assert method['offset'] == 24 and method['kind'] == 1
                assert slots[addr+24] == 0x5d00090 and slots[addr+24] in frames
                r.update(method=method['symbol'], method_va=hex(slots[addr+24]))
    assert events == {293, 303, 314, 322}
    assert sorted(lines) == [(293, 29), (303, 29), (314, 25), (322, 21), (331, 18)]


def build(folder, variant):
    paths = list(sorted(Path('work', folder, 'release/deps').glob(
        'hl_hf_probe-'+KEY+'.hl_hf_probe.*-cgu.*.rcgu.o')))
    assert len(paths) == 3
    with ExitStack() as stack:
        funcs = {}
        for path in sorted(paths):
            elf = ELFFile(stack.enter_context(path.open('rb')))
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_size'] and sym['st_info']['type'] == 'STT_FUNC':
                    funcs.setdefault(sym.name, []).append((elf, sym))
        (elf, sym), = [pair for k, pairs in funcs.items() if '14poll_read_body17h' in k
                       for pair in pairs if pair[1]['st_size'] == 2006]
        body, row = inspect(elf, sym, READER)
        row['source_offset'] = 0
        children = []
        for edge in row['relocations']:
            off = edge['offset']
            if off not in CHILDREN or (variant == 'orig' and off != 1960):
                continue
            label = edge['symbol']
            a = CHILDREN[off]
            assert edge['destination'] == hex(a)
            (obj, child), = [(obj, child) for obj, child in funcs[label.removeprefix('.text.')]
                             if not label.startswith('.text.') or obj is elf]
            _, helper = inspect(obj, child, a)
            children.append(dict(helper, reader_field=off))
        assert children[-1]['start'] == 0x14d4f60
        drop = children[-1]
        assert 'drop_in_place$LT$std..io..error..Error$GT$' in drop['symbol']
        catches = [s['st_size'] for k, pairs in funcs.items() if '10poll_catch17h' in k for _, s in pairs]
        if variant == 'orig':
            assert row['non_relocation_difference_offsets'] == [1955]
            assert body[1954:1960] == bytes.fromhex('488d7c2478e8')
            assert drop['source_length'] == 173 and catches == [1194]
        else:
            assert row['relocation_qualified'] and len(children) == len(CHILDREN)
            assert body[1954:1960] == bytes.fromhex('488b7c2478e8') and not catches
            assert [h['start'] for h in children if not h.get('relocation_qualified')] == [0x14cac50]
            assert drop['relocation_qualified']
            assert [r.get('relative') for r in drop['relocations']] == ['0x635de30']*4+[None]
            assert drop['relocations'][-1]['destination'] == '0x63f0a50'
            data_refs(elf, row['relocations'])
        return body, dict(row, consumer=variant, helpers=children, poll_catch_lengths=catches)


def main():
    results = {}
    for variant in ('orig', 'mix'):
        a, b = [build(folder, variant) for folder in (f'i12{variant}-a', f'i12{variant}-b')]
        assert a == b
        results[variant] = a
        row = a[1]
        for r in [row, *row['helpers']]:
            print(variant, hex(r['start']), r['source_length'], r['end']-r['start'],
                  'fields', len(r['relocations']), 'raw', r.get('raw_equal_bytes'),
                  'fixed', r.get('equal_non_relocation_bytes'), 'diff',
                  r.get('non_relocation_difference_offsets', [])[:8], 'LSDA', len(r['lsda'])//2 if 'lsda' in r else 'unchecked')
    code, good = results['mix']
    negative, bad = results['orig']
    assert code[:1955]+code[1956:] == negative[:1955]+negative[1956:]
    doc = dict(target_sha256=SHA, records=[good], control=bad)
    for name, content in [('reader.bin', code), ('records.json', (json.dumps(doc, indent=1)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(content)
        else:
            assert not sys.argv[1:] and (HERE/name).read_bytes() == content


if __name__ == '__main__':
    main()
