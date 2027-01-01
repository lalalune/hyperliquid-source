"""RE-001 #3906. Mempool address map constructor and both nested cleanup paths."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-map-builders-2da6f50'))
from maps import FREE, PANIC, RESUME, FIXED, c, check_cie, controls, edge, fde_extents
from maps import helper, imported, linked, objects, resolve, sha, unwind

A = 0x2daa670
ROW = 0x2303430
SORT = 0x36f2410
SLOT = 0x64e8510
CALLS = [ROW, 0x23a64e0, FREE, 0x24d7fa0, 0x26c8ef0, SLOT, 0x2de8910,
         PANIC, 0x2dec430, PANIC, ROW, FREE, RESUME, PANIC]
TYPES = ('alt_evm_primitives::Address, alloc::vec::Vec<(alt_evm_decode::state::Time, '
         'alt_evm_decode::node::TransactionSigned)>')
NAME = 'small_map::build::build::<' + TYPES + '>'


def constructor(index):
    [(obj, fn)] = [v[0] for s, v in index.items() if 'small_map5build5build' in s
                   and len(v) == 1 and c.demangle([s])[0] == NAME]
    return obj, fn


def run(root):
    t = c.Target()
    print('node115', c.SHA)
    imported(t)
    frames = {r['start']: r for r in fde_extents.eh_frame_records(t.raw)[1]}
    for caller, site in [(0x2790480, 0x27906ba), (0x27cb670, 0x27cb8b6),
                         (0x27d8150, 0x27d8318), (0x2810790, 0x281093f),
                         (0x281c6f0, 0x281c89b)]:
        edge(t, caller, site, A)
        print(hex(caller), hex(site), t.read(site, 5).hex(), hex(A))
    for site in (0x2303460, 0x23034c0):
        edge(t, ROW, site, 0x23001a0)
        print(hex(ROW), hex(site), t.read(site, 5).hex(), hex(0x23001a0))
    for site, raw in [(0x2daa696, '4983fc02'), (0x2daa7e0, '4983fc15'),
                      (0x2daa71a, '4983fc40'), (0x2daa6d0, '4883c130'),
                      (0x2303446, '488d7b10'), (0x2303456, '4c8da760010000')]:
        assert t.read(site, len(raw)//2).hex() == raw
        print(hex(site), raw)
    primary = objects(root/'limited', 10)
    default = objects(root/'link', 10)
    public = {s: entries[0] for s, entries in primary.items() if len(entries) == 1}
    obj, fn = constructor(primary)
    alt, other = constructor(default)
    negative = helper(t, alt, other, A)
    print('default', negative)
    assert negative['status'] == 'length' and negative['compiled'] == 481
    assert frames[A]['end'] == t.fde[A] == A+len(fn[1]) == A+543
    body = t.read(A, 543)
    rel = c.rows_for(fn)
    diff = c.byte_progress.compare(fn[1], body, rel)
    assert diff['relocation_qualified'] and linked(A, body, rel) == CALLS
    counts, bad, _ = c.operand_check(t, obj, fn, A)
    assert not bad
    eh = unwind(t, obj, fn, frames[A])
    eh['cie_hex'] = check_cie(t, obj, fn, frames[A])
    print(hex(A), hex(t.fde[A]), NAME, sha(fn[1]), sha(body))
    print('FDE', hex(eh['fde']), 'CFI', eh['cfi_hex'], 'LSDA', eh['lsda_hex'])
    print('raw', diff['raw_equal_bytes'], 'outside', diff['equal_non_relocation_bytes'])
    controls(t, A, body, fn[1], rel, CALLS)
    helpers = {}
    for dest, r, (offset, k, symbol, add) in zip(CALLS, rel, fn[2], strict=True):
        assert k == (9 if dest in (FREE, PANIC, SLOT) else 4)
        assert add == -4 and r['offset'] == offset
        r['destination'] = hex(dest)
        if k == 9:
            r['pointee'] = hex(t.rel[dest])
        if dest in FIXED:
            assert symbol.name.endswith(FIXED[dest])
            r['symbol'] = FIXED[dest]
        else:
            target = t.rel[dest] if dest == SLOT else dest
            unit, child = resolve(obj, symbol, public)
            role = c.demangle([child[0]])[0]
            r['symbol'] = role
            assert TYPES in role and frames[target]['end'] == t.fde[target]
            first = helper(t, unit, child, target)
            record = dict(limited=first)
            if dest == SLOT:
                assert target == SORT and first['status'] == 'length' and first['compiled'] == 283
                [(unit, child)] = default[child[0]]
                assert c.demangle([child[0]])[0] == role
                record['default'] = helper(t, unit, child, target)
                assert record['default']['status'] == 'qualified'
            else:
                assert first['status'] == 'qualified'
            edges = linked(target, t.read(target, len(child[1])), c.rows_for(child))
            record['destinations'] = list(map(hex, edges))
            if target == ROW:
                assert edges.count(0x23001a0) == 2
            if frames[target]['lsda'] is not None:
                record['unwind'] = unwind(t, unit, child, frames[target])
                check_cie(t, unit, child, frames[target])
            assert helpers.setdefault(hex(target), record) == record
            print(hex(target), first['status'], first['compiled'], first['linked'],
                  'default' if dest == SLOT else 'limited', 'qualified')
        print(offset, k, add, dest-A-offset-4, hex(dest), r['symbol'])
    assert len(helpers) == 7
    raw = diff['raw_equal_bytes']
    row = dict(start=A, end=t.fde[A], component='foundation', dependency=None,
               caller='0x27cb670', call_site='0x27cb8b6', symbol='SmallMap '+NAME, rust_symbol=NAME,
               offset=0, body_sha256=sha(fn[1]), target_body_sha256=sha(body),
               unwind=eh, comparison=diff, raw_equal_bytes=raw, operands=dict(counts),
               helpers=helpers, relocations=rel)
    print('LSDA bytes', len(eh['lsda_hex'])//2)
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=1, bytes_total=543,
               raw_equal_bytes=raw, unique_bodies=1, windows=[row])
    return {'bodies.bin': bytes(fn[1]), 'census.json': (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert __debug__
    for file, data in run(args.root).items():
        print(file, sha(data))
        if args.write:
            (HERE/file).write_bytes(data)
        else:
            assert (HERE/file).read_bytes() == data
