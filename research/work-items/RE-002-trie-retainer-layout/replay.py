"""Compare two retainer call trees and vary versions and features offline."""
from contextlib import ExitStack
import json
from pathlib import Path
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, digest, frames, inspect, read, text

HERE = Path(__file__).resolve().parent
TREES = [(0x143aa90, 0x143a860, 0x143a7e0, 0x143aa60, 0x1437150),
         (0x144bf30, 0x144bd00, 0x144bc80, 0x144bf00, 0x144d6b0)]
KEYS = ['..ProofRetainer$GT', '..HashBuilder$GT', '..AddedRemovedKeys$GT',
        '..AddedRemovedKeysTracking$GT', '9drop_slow17h']
DIS = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DIS.detail = True


def measure(directory, mode):
    d = directory / mode
    with ExitStack() as stack:
        symbols = {}
        for path in sorted((d/'objects').glob('*.o')):
            elf = ELFFile(stack.enter_context(path.open('rb')))
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] != 'STT_FUNC' or not sym['st_size']:
                    continue
                for k in KEYS + ['5sizes17h']:
                    if k in sym.name:
                        assert k not in symbols
                        symbols[k] = elf, sym
        _, layout, rels = text(*symbols['5sizes17h'])
        ins = list(DIS.disasm(layout, 0))
        assert not rels and [i.mnemonic for i in ins] == ['mov']*4 + ['ret']
        sizes = [i.operands[1].imm for i in ins[1:4]]
        assert [i.operands[0].mem.disp for i in ins[1:4]] == [0, 8, 16]
        result = dict(lock=digest((d/'Cargo.lock').read_bytes()), sizes=sizes,
                      layout_code=layout.hex())
        blob = bytearray()
        full = mode in ('default', 'rand')
        rows = []
        for tree in TREES if full else TREES[:1]:
            group = []
            for key, start in zip(KEYS if full else KEYS[:2], tree):
                body, row = inspect(*symbols[key], start)
                if not row.get('relocation_qualified'):
                    # A differing instruction stream need not encode the same fields.
                    row['relocations'] = text(*symbols[key])[2]
                if mode == 'default' and key == KEYS[0]:
                    if not blob:
                        blob.extend(body)
                    assert body == blob
                    row['source_offset'] = 0
                group.append(row)
            if full:
                check_edges(group)
            rows.append(group)
        return dict(result, trees=rows), bytes(blob)


def check_edges(group):
    assert all(r['relocation_qualified'] for r in group)
    root, parent, keys, tracking, arc = group
    for row in group:
        calls = {}
        code = read(row['start'], row['bytes'], '.text')
        for i in DIS.disasm(code, row['start']):
            if i.mnemonic == 'call' and i.bytes[0] == 0xe8:
                calls[i.address+1-row['start']] = i.operands[0].imm
        edges = {}
        for f in row['relocations']:
            name = f['symbol']
            addr = int(f.get('relative', f['destination']), 16)
            if name == '_rjem_sdallocx':
                assert (f['kind'], f['destination'], addr) == (9, '0x64df4a0', 0x635de30)
            elif name == '_Unwind_Resume':
                assert f['kind'] == 4 and addr == 0x63f0a50
            elif 'panic_in_cleanup' in name:
                assert row is parent and addr == 0x1680cab
            else:
                dest, = [r for r in group if r['symbol'] == name.removeprefix('.text.')]
                assert dest['start'] == addr
                edges[f['offset']] = addr
                if dest is not arc:
                    assert f['kind'] == 4 and calls[f['offset']] == addr
        if row is root:
            assert edges == {489: keys['start'], 501: tracking['start']}
            assert [i.address-root['start'] for i in DIS.disasm(code, root['start'])
                    if i.mnemonic == 'call' and i.op_str == 'qword ptr [rcx + 0x20]'] == [207]
        elif row is parent:
            assert edges == {317: arc['start'], 380: root['start'], 456: root['start']}
        else:
            assert not edges


def emit(path, data):
    if sys.argv[1:] == ['--write']:
        (HERE/path).write_bytes(data)
    else:
        assert not sys.argv[1:] and (HERE/path).read_bytes() == data


def main():
    print('Linux x86-64 #115', SHA)
    results = {}
    for mode in ('default', 'std', 'hashbrown', 'old', 'primitive', 'rand'):
        a, b = [measure(Path('work/retainer-115')/copy, mode) for copy in ('a', 'b')]
        assert a == b
        results[mode], data = a
        if mode == 'default':
            code = data
        print(mode, 'two builds', results[mode]['lock'], results[mode]['sizes'])
        for group in results[mode]['trees']:
            for r in group:
                print(hex(r['start']), r['source_length'], r['end']-r['start'],
                      r.get('raw_equal_bytes'), r.get('equal_non_relocation_bytes'),
                      r.get('non_relocation_difference_offsets'))
    first = {k: v['trees'][0] for k, v in results.items()}
    assert first['primitive'][0]['source_body_sha256'] == (
        '46c23a95d5daf5808cee921a07b64e9dbc10f197db89f551f5e139e8cf20520e')
    assert first['primitive'][0]['non_relocation_difference_offsets'] == [68,84,85,100,250,280,350,378]
    assert results['primitive']['lock'] == results['rand']['lock']
    assert results['primitive']['sizes'] == [32,264,504]
    assert results['default']['sizes'] == results['rand']['sizes'] == [40,280,520]
    assert [r['source_body_sha256'] for r in first['rand']] == [
        r['source_body_sha256'] for r in first['default']]
    assert first['old'][0]['relocation_qualified'] and first['old'][1]['source_length'] == 485
    assert first['std'][0]['relocation_qualified']
    assert first['std'][1]['non_relocation_difference_offsets'] == [141,157,177]
    assert [r['source_length'] for r in first['hashbrown']] == [432,513]
    records = [tree.pop(0) for tree in results['default']['trees']]
    doc = dict(target_sha256=SHA, bodies_sha256=digest(code), records=records, builds=results)
    emit('bodies.bin', code)
    emit('records.json', (json.dumps(doc, indent=1)+'\n').encode())


if __name__ == '__main__':
    main()
