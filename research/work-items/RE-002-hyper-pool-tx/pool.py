"""Compare two PoolTx drops and resolve the separate sender cleanup paths."""
from contextlib import ExitStack
from pathlib import Path
import json
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'research/work-items/RE-002-hyper-task-cells')
from cells import SHA, controls, digest, frames, inspect, prior, read

HERE = Path(__file__).resolve().parent
SITES = {0x2311d60: (0x22fd8d0, 0x22fd967, 0x2306a70),
         0x24b6150: (0x24b6470, 0x24b6507, 0x24b1490)}
POOL = 'ptr81drop_in_place$LT$hyper..client..client..PoolTx$LT$hyper..body..body..Body'


def load(stack, root):
    defs = {}
    for p in sorted(root.glob('hl_tcell_bin.*rcgu.o')):
        if 'hl_tcell_bin.hl_tcell_bin' not in p.name and 'hyper-' not in p.name:
            continue
        elf = ELFFile(stack.enter_context(p.open('rb')))
        for s in elf.get_section_by_name('.symtab').iter_symbols():
            if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                defs.setdefault(s.name, []).append((elf, s))
    return defs


def caller(a, start, site):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    end = frames[start]['end']
    op, = [i for i in md.disasm(read(start, end-start, '.text'), start) if i.address == site]
    assert op.bytes[0] == 232 and site+5+struct.unpack('<i', op.bytes[1:])[0] == a
    return dict(start=start, end=end, site=site, instruction=op.bytes.hex())


def build(pass_id):
    base = Path('work/hyper-pool-tx-115')/pass_id
    blob, records, helpers, negative = bytearray(), [], {}, []
    with ExitStack() as stack:
        defs = load(stack, base)
        (elf, sym), = [p for name, pairs in defs.items() if POOL in name
                       for p in pairs if p[1]['st_size'] == 496]
        for a, (start, site, sender) in SITES.items():
            code, row = inspect(elf, sym, a)
            assert row['relocation_qualified'] and len(row['relocations']) == 14
            if not blob:
                blob.extend(code)
            assert blob[:496] == code
            row.update(source_offset=0, controls=controls(row, code), caller=caller(a, start, site),
                       prior=prior(a, read(a, len(code), '.text')))
            records.append(row)
            for r in row['relocations']:
                name = r['symbol'].removeprefix('.text.')
                dest = int(r.get('relative', r['destination']), 16)
                if name == '_Unwind_Resume':
                    assert dest == 0x63f0a50
                    continue
                if 'panic_in_cleanup' in name:
                    assert dest == 0x1680cab
                    continue
                local = r['symbol'].startswith('.text.')
                if local:
                    assert dest == sender and 'UnboundedSender' in name
                if dest in helpers:
                    assert helpers[dest]['symbol'] == name
                    continue
                pair, = [p for p in defs[name] if not local or p[0] is elf]
                body, helper = inspect(*pair, dest)
                assert helper['relocation_qualified']
                helpers[dest] = dict(helper, source_offset=len(blob))
                blob.extend(body)
        assert set(helpers) == {0x2306a70, 0x24b1490, 0x2ccfad0, 0x2e8a590, 0x2e8a390}
        left, right = [r['relocations'] for r in records]
        assert [x['offset'] for x, y in zip(left, right) if x != y] == [397, 420]
        for name, pairs in load(stack, base/'control').items():
            if name.split('.llvm.')[0] != sym.name.split('.llvm.')[0]:
                continue
            for pair in pairs:
                body, neg = inspect(*pair, 0x2311d60)
                assert neg['extent_mismatch']
                negative.append(dict(neg, source_offset=len(blob)))
                blob.extend(body)
        assert sorted(r['source_length'] for r in negative) == [15, 122, 149, 149, 149, 149, 218, 218]
    return bytes(blob), dict(target_sha256=SHA, records=records, helpers=list(helpers.values()),
                             sixteen_cgu=negative)


if __name__ == '__main__':
    blob, result = build('a')
    assert (blob, result) == build('b')
    print('Linux x86-64 #115', SHA, 'two builds', digest(blob))
    print('VA, length, raw, fixed equal, fixed total, previous raw')
    for r in result['records'] + result['helpers']:
        print(hex(r['start']), r['source_length'], r['raw_equal_bytes'], r['equal_non_relocation_bytes'],
              r['non_relocation_bytes'], r.get('prior', {}).get('raw_equal_bytes'))
    print('16 CGUs', sorted(r['source_length'] for r in result['sixteen_cgu']))
    for name, data in [('bodies.bin', blob), ('records.json', (json.dumps(result, indent=2, sort_keys=True)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(data)
        else:
            assert not sys.argv[1:] and data == (HERE/name).read_bytes()
