"""RE-012. Recheck both stable ordering routes of the #115 TCP traffic reporter."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent/'RE-012-node115-registry-keys'))
from replay import SHA256, Units, compare, displacement, image, require, row, sha, stable

SHORT, MAIN, DRIFT, QUICK = 0x4768f00, 0x476c990, 0x4787550, 0x476ccf0
PIVOT, SMALL, FOUR, EIGHT = 0x47678b0, 0x4769010, 0x4768060, 0x47689b0
SIGN, COPY, UNWIND, QPTR = 0x4559c0, 0x64df508, 0x63f0a50, 0x64eb180
FREE, ALLOC, ERROR = 0x64df4a0, 0x64df480, 0x64df498
ORDER, FORMAT, INDEX = 0x64dfb58, 0x64df6b8, 0x64df570
MSG, SPLIT, RANGE = 0x7e1425, 0x6496500, 0x6496518
OPERANDS = {
    SHORT: [SIGN],
    MAIN: [ERROR, ALLOC, DRIFT, FREE, ERROR, UNWIND, FREE, UNWIND],
    DRIFT: [SIGN, QPTR, SIGN, COPY, SIGN, QPTR, SIGN, QPTR, SIGN, COPY, SIGN, SIGN, QPTR],
    QUICK: [SIGN, PIVOT, SIGN, COPY, SIGN, QPTR, SIGN, COPY, SIGN, SIGN, DRIFT, SMALL,
            MSG, SPLIT, FORMAT, RANGE, INDEX],
    PIVOT: [PIVOT, PIVOT, PIVOT, SIGN],
    SMALL: [EIGHT, EIGHT, FOUR, FOUR, SIGN, SIGN, SIGN, ORDER, COPY, UNWIND],
    FOUR: [SIGN],
    EIGHT: [FOUR, FOUR, SIGN, ORDER],
}
GOT = {
    FREE: ('_rjem_sdallocx', 0x635de30), ALLOC: ('_rjem_malloc', 0x6355830),
    ERROR: ('12handle_error', 0x141e264), ORDER: ('panic_on_ord_violation', 0x1686060),
    FORMAT: ('9panic_fmt', 0x1680e80), INDEX: ('slice_index_fail', 0x16817e0),
}
LITERALS = {SIGN: struct.pack('<QQ', 1 << 63, 1 << 63), MSG: b'mid > len'}
LOCATIONS = {SPLIT: (77, 31), RANGE: (71, 23)}


def trace(im, u):
    # Keep the lock release, thresholds, both calls and return to the writer together.
    spans = {
        0x4781cb7: 'f00fb00d61bfd7010f8502010000',
        0x4781cdf: '4883fe020f83f2000000',
        0x4781ddb: '4883fe157314488d4c2430ba01000000e81071feffe9f4feffff488d542430ff157893d601',
        0x4781e00: 'e9e4feffff',
        0x4781d12: 'e809dcfeff',
        0x4768fd8: '4a8b5c17e84989de4909ce4989df4d31c74831cb4d0f49fe498d5af04d39fb72c7',
        0x476c9c6: '4881fb01010000',
        0x476ca29: '4883fe41410f92c04c89fa4d89f1e814ab0100',
    }
    for pc, code in spans.items():
        require(im.read(pc, len(code)//2).hex() == code, f'instruction at {pc:#x}')
    require(im.relative()[0x6497428+24] == 0x4781880, 'traffic task poll')
    require(displacement(0x4781deb, im.read(0x4781deb, 5), 1) == SHORT, 'small path')
    require(displacement(0x4781dfa, im.read(0x4781dfa, 6), 2) == 0x64eb178 and
            im.relative()[0x64eb178] == MAIN, 'large path')
    require(displacement(0x4781d12, im.read(0x4781d12, 5), 1) == 0x476f920, 'line writer')
    name, = (n for n in u.all if n.startswith('_ZN9net_utils') and '4logs14traffic_logger28' in n)
    poll = u.func(None, (name, '', 0, 0, 0))
    previous = json.loads((HERE.parent/'RE-012-node115-report-timers/records.json').read_text())
    before, = (r for r in previous['supporting'] if r['start'] == 0x4781880)
    require(previous['target_sha256'] == SHA256 and sha(poll[3]) == before['source_body_sha256'],
            'reporter caller changed')
    first = u.child(poll, 346, 'insertion_sort_shift_left')
    main = u.child(poll, 368, 'driftsort_main')
    drift = u.child(main, 168, '5drift4sort')
    quick = u.child(drift, 357, 'quicksort9quicksort')
    small = u.child(quick, 2272, 'small_sort_general_with_scratch')
    funcs = {SHORT: first, MAIN: main, DRIFT: drift, QUICK: quick, SMALL: small,
             PIVOT: u.child(quick, 287, 'median3_rec'), FOUR: u.child(small, 160, 'sort4_stable'),
             EIGHT: u.child(small, 90, 'sort8_stable')}
    return funcs, dict(spans=spans, poll=stable(name), poll_sha256=sha(poll[3]),
                       source_calls=[346, 368], target_calls=[0x4781deb, 0x4781dfa])


def bind(im, u, funcs, pc, body, rel, dest):
    off, k, a, sym = rel
    require(a == -4 and displacement(pc, body, off) == dest, f'redirected operand at {pc+off:#x}')
    obj = funcs[pc][0]
    result = dict(offset=off, symbol=stable(sym[0]), operand=dest)
    if dest in funcs or dest == QPTR:
        target = QUICK if dest == QPTR else dest
        require(k == (9 if dest == QPTR else 4), 'local transfer type')
        if dest == QPTR:
            require(im.relative()[dest] == QUICK, 'wrong quicksort slot')
        child = u.func(obj, sym)
        require(child == funcs[target], f'object child at {pc+off:#x}')
        result.update(target=im.exact_fde(target), source_sha256=sha(child[3]))
    elif dest in GOT:
        fragment, address = GOT[dest]
        require(k == 9 and fragment in sym[0] and im.relative()[dest] == address, 'GOT callee')
        result['target'] = im.exact_fde(address)
    elif dest == COPY:
        require(k == 9 and im.imports[dest] == sym[0] == 'memcpy', 'copy')
    elif dest == UNWIND:
        stub = im.read(UNWIND, 6)
        slot = displacement(UNWIND, stub, 2)
        require(k == 4 and stub[:2].hex() == 'ff25' and
                im.imports[slot] == sym[0] == '_Unwind_Resume', 'unwind')
        result['slot'] = slot
    else:
        require(k == 2, 'constant reference')
        owner, sec, pos = u.data(obj, sym)
        if dest in LITERALS:
            value = LITERALS[dest]
            require(owner.data[sec][pos:pos+len(value)] == im.read(dest, len(value)) == value,
                    'literal')
            result['data'] = value.hex()
        else:
            line, col = LOCATIONS[dest]
            path = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/slice/sort/stable/quicksort.rs'
            (field, kind, add, file), = owner.rela(sec)
            require((field-pos, kind) == (0, 1), 'source pointer')
            child, section, start = u.data(owner, file)
            require(child.data[section][start+add:start+add+len(path)] ==
                    im.read(im.relative()[dest], len(path)) == path, 'sysroot path')
            require(owner.data[sec][pos+8:pos+24] == im.read(dest+8, 16) ==
                    struct.pack('<QII', len(path), line, col), 'quicksort location')
            result['source'] = [path.decode(), line, col]
    return result


def run(directory):
    im = image()
    u = Units(directory, 'tcp-reports')
    funcs, caller = trace(im, u)
    report = dict(target_sha256=SHA256, caller=caller, records=[], supporting=[])
    pos, redirects, mutations, raw = 0, 0, 0, []
    for pc, operands in OPERANDS.items():
        fn = funcs[pc]
        entry = row(im, u, pc, fn, pos)
        require(entry['comparison']['relocation_qualified'], f'comparison at {pc:#x}')
        body = bytes.fromhex(entry['target'])
        entry['bindings'] = []
        mask = set()
        for rel, dest in zip(fn[0].rela(fn[2]), operands, strict=True):
            entry['bindings'].append(bind(im, u, funcs, pc, body, rel, dest))
            off = rel[0]
            mask.update(range(off, off+4))
            bad = bytearray(body)
            bad[off] ^= 1
            require(compare(fn[3], bad, entry['relocations'])['relocation_qualified'], 'mask')
            try:
                bind(im, u, funcs, pc, bad, rel, dest)
            except ValueError:
                redirects += 1
            else:
                raise ValueError('redirect accepted')
        for i in set(range(len(body))) - mask:
            bad = bytearray(body)
            bad[i] ^= 1
            require(not compare(fn[3], bad, entry['relocations'])['relocation_qualified'],
                    'instruction mutation')
            mutations += 1
        report['supporting' if pc == MAIN else 'records'].append(entry)
        raw.append(fn[3].hex()+'\n')
        pos += len(fn[3])
    report['controls'] = dict(instructions=mutations, operands=redirects)
    return report, ''.join(raw)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, raw = run(args.directory)
    for name, data in [('records.json', json.dumps(report, indent=2, sort_keys=True)+'\n'), ('rebuilt.hex', raw)]:
        if args.write:
            (HERE/name).write_text(data)
        else:
            require((HERE/name).read_text() == data, name+' changed')
    print(SHA256, report['controls'])
    for r in report['records']+report['supporting']:
        c = r['comparison']
        print(hex(r['start']), r['source_size'], c['raw_equal_bytes'],
              c['non_relocation_bytes'], c['non_relocation_difference_offsets'])

