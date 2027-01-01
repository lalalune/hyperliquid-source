"""Check the normal connector poll, direct helper extents, imports and dispatch tables."""
from collections import defaultdict
from contextlib import ExitStack
import json
from pathlib import Path
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-h1-reader-import')
from reader import SHA, constant, digest, frames, inspect, read, relocations, slots

HERE = Path(__file__).resolve().parent
POLL = 0x15d09e0
VT = 0x6400f80
LOCK = '30891900dba5f53faed4f54dc387c22bfb3c666acf9e86422976a7b1bd3d39f5'
SOURCE = {'baseline': 'd832fb9ebe0cbf470a57b300ae368e285cdfa2934c10c9057ceee7d3fefd8a07',
          'gated': '1bd52bfd744336af4e7f7afee3d99fc70ad8b363e4e406703be33512fa762bd0'}


def references(elf, sym, row):
    assert frames[0x15d0660]['end'] == 0x15d09d2
    lea = read(0x15d08ff, 7, '.text')
    assert lea[:3] == b'\x48\x8d\x15' and 0x15d0906+struct.unpack('<i', lea[3:])[0] == VT
    assert slots[VT+24] == POLL and slots[VT] == 0x15dbe70
    assert struct.unpack('<QQ', read(VT+8, 16)) == (296, 8)
    row.update(caller_lea=lea.hex(), vtable=hex(VT), drop=hex(slots[VT]))
    with open('artifacts/node/115/hl-node', 'rb') as fp:
        node = ELFFile(fp)
        dyn = node.get_section_by_name('.dynsym')
        imports = {r['r_offset']: dyn.get_symbol(r['r_info_sym']).name
                   for r in node.get_section_by_name('.rela.dyn').iter_relocations()
                   if r['r_info_type'] == 6}
    bases = []
    for r in row['relocations']:
        a = int(r['destination'], 16)
        label = r['symbol']
        if r['kind'] == 9 and a not in slots:
            assert imports[a] == label
            r['import'] = imports[a]
        if r['kind'] != 2:
            continue
        if label == '.rodata.'+sym.name:
            assert a == 0x469998
            bases.append(r['addend']+4)
        elif a == 0x469ae2:
            value = constant(elf, label)
            assert value == b'future polled after completion' == read(a, len(value))
            r['literal'] = value.decode()
        elif a in (0x63f90d8, 0x63f9240):
            size = 32 if a == 0x63f90d8 else 40
            assert struct.unpack('<QQ', read(a+8, 16)) == (size, 8)
            assert slots[a] in frames
            r.update(target_drop=hex(slots[a]), size=size)
        else:
            n, line, col = struct.unpack('<QII', read(a+8, 16))
            _, src_line, src_col = struct.unpack('<QII', constant(elf, label)[8:])
            path = read(slots[a], n)
            if a == 0x6401038:
                assert path == b'z_forks/hyper-tls-fork/src/client.rs'
                assert (line, col, src_line, src_col) == (127, 19, 135, 19)
            else:
                assert path.endswith(b'z_vendor/tokio-native-tls/src/lib.rs')
                assert (line, col) == (src_line, src_col)
            r.update(path_va=hex(slots[a]), line=line, column=col, public_line=src_line)
    assert bases == [0, 20, 36]
    table = list(relocations(elf, '.rodata.'+sym.name))
    assert len(table) == 14
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    body = read(POLL, row['source_length'], '.text')
    starts = {i.address for i in md.disasm(body, POLL)}
    for i, entry in enumerate(table):
        pos = i*4
        assert entry['kind'] == 2 and entry['offset'] == pos and entry['symbol'] == '.text.'+sym.name
        base = max(b for b in bases if b <= pos)
        disp = struct.unpack('<i', read(0x469998+pos, 4, '.rodata'))[0]
        dest = 0x469998+base+disp
        assert dest == POLL+entry['addend']-pos+base and dest in starts
        entry.update(target_disp=disp, case_va=hex(dest))
    row['jump_table'] = table


def build(copy, mode):
    directory = Path(f'work/i15-{copy}-{mode}')
    assert digest((directory/'Cargo.lock').read_bytes()) == LOCK
    assert digest((directory/'openssl.rs').read_bytes()) == SOURCE[mode]
    paths = sorted(directory.glob('*.rcgu.o'))
    assert len(paths) == 2
    with ExitStack() as stack:
        funcs = defaultdict(list)
        for path in paths:
            obj = ELFFile(stack.enter_context(path.open('rb')))
            for s in obj.get_section_by_name('.symtab').iter_symbols():
                if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                    funcs[s.name].append((obj, s))
        (elf, sym), = [pair for name, pairs in funcs.items() if
                       'hyper_tls..client..HttpsConnector' in name and '4call' in name
                       and 'closure' in name and 'drop_in_place' not in name
                       for pair in pairs if pair[1]['st_size'] > 1000]
        body, row = inspect(elf, sym, POLL)
        assert len(body) == 2827 and len(row['relocations']) == 70
        if mode == 'baseline':
            assert row['non_relocation_difference_offsets'] == [1019, 1102, 1571, 1815, 1930]
            return body, row
        assert row['relocation_qualified'] and len(row['lsda']) == 320
        references(elf, sym, row)
        children = {}
        for edge in row['relocations']:
            if edge['kind'] != 4:
                continue
            label = edge['symbol']
            a = int(edge['destination'], 16)
            if label == '_Unwind_Resume':
                assert a == 0x63f0a50
                continue
            (obj, child), = [pair for pair in funcs[label.removeprefix('.text.')]
                             if not label.startswith('.text.') or pair[0] is elf]
            _, helper = inspect(obj, child, a)
            assert children.setdefault(a, helper) == helper
        assert len(children) == 13
        assert {a for a, r in children.items() if r.get('extent_mismatch')} == {
            0x15d1650, 0x14cea00, 0x14cdfd0, 0x15da4d0, 0x14c4a90}
        assert sum(r.get('relocation_qualified', False) for r in children.values()) == 8
        row.update(helpers=list(children.values()), source_offset=0)
        return body, row


def main():
    print(SHA, 'lock', LOCK)
    results = {}
    for mode in SOURCE:
        b, row = build('a', mode)
        assert (b, row) == build('b', mode)
        results[mode] = b, row
        print(mode, SOURCE[mode], hex(POLL), hex(row['end']), 'two builds', row['source_body_sha256'],
              'raw', row['raw_equal_bytes'], 'fixed bytes', row['non_relocation_bytes'],
              'residual', row['non_relocation_difference_offsets'])
    bad, ctrl = results['baseline']
    body, record = results['gated']
    diff = [(i, a, b) for i, (a, b) in enumerate(zip(bad, body)) if a != b]
    assert [i for i, _, _ in diff] == ctrl['non_relocation_difference_offsets']
    print('baseline to gated', diff)
    print('imports', sorted({r['import'] for r in record['relocations'] if 'import' in r}))
    for h in record['helpers']:
        print(hex(h['start']), h['source_length'], h['end']-h['start'],
              'qualified' if h.get('relocation_qualified') else 'extent mismatch')
    doc = dict(target_sha256=SHA, lock_sha256=LOCK, openssl_rs_sha256=SOURCE,
               records=[record], control=ctrl, changes=diff)
    for name, buf in [('records.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()),
                      ('poll.bin', body), ('baseline.bin', bad)]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(buf)
        else:
            assert not sys.argv[1:] and (HERE/name).read_bytes() == buf


if __name__ == '__main__':
    main()
