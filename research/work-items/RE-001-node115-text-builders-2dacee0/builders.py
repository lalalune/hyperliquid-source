"""Verify the four text builder instances and their distinct call vectors."""
import argparse
from collections import Counter
import io
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-vote-row-bindings-27d25c0'))
from verify import c, check_cie, edge, fde_extents, helper, imports, resolve, sha, unwind

S = 'alloc::string::String'
T = 'map_rows::Text'
# Key is always a string layout. Group by second field cleanup, then keep
# separate witnesses within each group. The wrapper spelling is arbitrary.
CASES = {
    0x2da67e0: (f'core::option::Option<{T}>', 0x27fac30, 0x27fae06,
                0x24d2570, 0x26cdf20, 0x2326a80, 0x23a5680, 0x64e8400, 0x36fa360, 0x2def1c0, 0x2df12e0),
    0x2dac210: (S, 0x27d2b50, 0x27d2cec,
                0x24d46f0, 0x26cb850, 0x2328340, 0x23ae820, 0x64e8588, 0x36e98b0, 0x2de0da0, 0x2de6850),
    0x2dacee0: (f'core::option::Option<{S}>', 0x27dd250, 0x27dd426,
                0x24d2570, 0x26cdf20, 0x2326a80, 0x23b07e0, 0x64e85c0, 0x36ee980, 0x2def1c0, 0x2df1c30),
    0x2dae450: (T, 0x2804040, 0x28041dc,
                0x24d3d40, 0x26d2230, 0x2326d60, 0x239f680, 0x64e8618, 0x36e3760, 0x2decb00, 0x2def460),
}
BCMP, FREE, PANIC, RESUME = 0x64df9f8, 0x64df4a0, 0x64df4c0, 0x63f0a50
FIXED = {BCMP: 'bcmp', FREE: '_rjem_sdallocx', PANIC: 'panic_in_cleanup', RESUME: '_Unwind_Resume'}


def imported(t):
    imports(t)
    elf = c.ELFFile(io.BytesIO(t.raw))
    sec = elf.get_section_by_name('.rela.dyn')
    [r] = [r for r in sec.iter_relocations() if r['r_offset'] == BCMP]
    if not (elf.get_section(sec['sh_link']).get_symbol(r['r_info_sym']).name == 'bcmp'):
        raise AssertionError()
    if not (r['r_info_type'] == 6 and r['r_addend'] == 0):
        raise AssertionError()
    if not (t.rel[FREE] == 0x635de30 and t.rel[PANIC] == 0x1680cab):
        raise AssertionError()


def linked(a, code, fields):
    return [a + r['offset'] + 4 + struct.unpack_from('<i', code, r['offset'])[0] for r in fields]


def controls(t, a, code, source, rel, expected):
    for shift in (-1, 1):
        if not (not c.byte_progress.compare(source, t.read(a+shift, len(code)), rel)['relocation_qualified']):
            raise AssertionError()
    masked = {r['offset']+i for r in rel for i in range(4)}
    for i in range(len(code)):
        bad = bytearray(code)
        bad[i] ^= 1
        if not (c.byte_progress.compare(source, bad, rel)['relocation_qualified'] == (i in masked)):
            raise AssertionError()
        if i in masked:
            if not (linked(a, bad, rel) != expected):
                raise AssertionError()
    for other in CASES:
        if other == a:
            continue
        twin = t.read(other, len(code))
        if not (c.byte_progress.compare(source, twin, rel)['relocation_qualified']):
            raise AssertionError()
        if not (linked(other, twin, rel) != expected):
            raise AssertionError()


def run(root):
    t = c.Target()
    print('node115', c.SHA)
    imported(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    objects, public, builders = [], {}, {}
    for path in sorted(root.glob('map_rows.*.rcgu.o')):
        if not (path.with_suffix('.thin-lto-after-pm.bc').stat().st_size > 0):
            raise AssertionError()
        o = c.Obj(path)
        objects.append(o)
        exported = {s.name for s in o.st.iter_symbols() if s['st_info']['bind'] != 'STB_LOCAL'}
        for f in o.funcs:
            if f[0] in exported:
                if not (f[0] not in public):
                    raise AssertionError()
                public[f[0]] = o, f
            if f[0].startswith('_RINvNtC') and 'small_map5build5build' in f[0]:
                name = c.demangle([f[0]])[0]
                if not (name not in builders):
                    raise AssertionError()
                builders[name] = o, f
    if not (len(objects) == 6 and len(builders) == 4):
        raise AssertionError()
    for src, site, dest in [(0x27f8dd0, 0x27f8fe4, 0x2dacee0), (0x2818590, 0x28187a4, 0x2da67e0),
                            (0x27d2b50, 0x27d2c26, 0x1b59af0), (0x2804040, 0x2804116, 0x1abcd10),
                            (0x1b59af0, 0x1b59ca2, 0x1b8ddb0), (0x1abcd10, 0x1abcec2, 0x1b8ddb0)]:
        edge(t, src, site, dest)
        print(hex(src), hex(site), 'calls', hex(dest))
    rows, pool = [], bytearray()
    for a, (value, caller, site, shrink, insert, drop, tree, sort, drift, vector, deque) in CASES.items():
        edge(t, caller, site, a)
        name = f'small_map::build::build::<{S}, {value}>'
        o, f = builders[name]
        if not (frames[a]['end'] == t.fde[a] == a+len(f[1]) == a+435):
            raise AssertionError()
        code = t.read(a, len(f[1]))
        rel = c.rows_for(f)
        result = c.byte_progress.compare(f[1], code, rel)
        if not (result['relocation_qualified'] and result['equal_non_relocation_bytes'] == 387):
            raise AssertionError()
        counts, bad, _ = c.operand_check(t, o, f, a)
        if not (not bad and t.rel[sort] == drift):
            raise AssertionError()
        expected = [shrink, insert, BCMP, drop, FREE, tree, sort, vector, RESUME, deque, RESUME, PANIC]
        if not (linked(a, code, rel) == expected):
            raise AssertionError()
        print(hex(caller), hex(site), 'calls', hex(a), hex(t.fde[a]), name)
        print('source', sha(f[1]), 'target', sha(code), 'raw', result['raw_equal_bytes'], 'outside', 387)
        if not (t.read(drop+0x20, 4) == bytes.fromhex('4983c630')):
            raise AssertionError()
        guard = t.read(drop+0x42, 2)
        if not (guard == (b'\x7e\xdc' if 'Option' in value else b'\x74\xdc')):
            raise AssertionError()
        print('stride 48, second guard', guard.hex(), 'at', hex(drop+0x42))
        ah = unwind(t, o, f, frames[a])
        ah['cie_hex'] = check_cie(t, o, f, frames[a])
        print('FDE', hex(ah['fde']), 'CFI', ah['cfi_hex'], 'LSDA', ah['lsda_hex'])
        support = {}
        for dest, r, (_, k, s, add) in zip(expected, rel, f[2], strict=True):
            if not (k == (9 if dest in (BCMP, FREE, sort, PANIC) else 4) and add == -4):
                raise AssertionError()
            r['destination'] = hex(dest)
            if dest in (FREE, sort, PANIC):
                r['pointee'] = hex(t.rel[dest])
            if dest in FIXED:
                if not (s.name.endswith(FIXED[dest])):
                    raise AssertionError()
            else:
                owner, child = resolve(o, s, public)
                r['symbol'] = child[0]
                target = drift if dest == sort else dest
                h = helper(t, owner, child, target)
                if not (h['status'] == ('length' if dest in (tree, sort) else 'qualified')):
                    raise AssertionError()
                support[hex(target)] = h
                print('helper', hex(target), h['compiled'], h['linked'], h['status'], h.get('raw'))
        print('offset:type:disp:linked', *(f"{r['offset']}:{r['type']}:{d-a-r['offset']-4}:{hex(d)}"
                                          for r, d in zip(rel, expected, strict=True)))
        controls(t, a, code, f[1], rel, expected)
        rows.append(dict(start=a, end=t.fde[a], component='foundation', dependency=None, caller=hex(caller),
                         call_site=hex(site), symbol='SmallMap text layout ' + name, rust_symbol=name,
                         offset=len(pool), body_sha256=sha(f[1]), target_body_sha256=sha(code), unwind=ah,
                         comparison=result, raw_equal_bytes=result['raw_equal_bytes'], operands=dict(counts),
                         helpers=support, relocations=rel))
        pool.extend(f[1])
    for i in (5, 6, 9):
        if not (len({r['relocations'][i]['symbol'] for r in rows}) == 4):
            raise AssertionError()
        if not (len({r['relocations'][i]['destination'] for r in rows}) == 4):
            raise AssertionError()
    totals = Counter()
    for r in rows:
        totals.update(raw=r['raw_equal_bytes'], fields=len(r['relocations']),
                      outside=r['comparison']['equal_non_relocation_bytes'], lsda=len(r['unwind']['lsda_hex'])//2)
    print('rejected both shifts per body, 1740 flips with destination checks, 12 twin swaps')
    print('totals', len(pool), dict(totals))
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=4, bytes_total=len(pool),
               raw_equal_bytes=totals['raw'], unique_bodies=len({w['body_sha256'] for w in rows}), windows=rows)
    return {'bodies.bin': bytes(pool), 'census.json': (json.dumps(doc, indent=2)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__):
        raise AssertionError()
    for file, data in run(args.root).items():
        print(file, sha(data))
        if args.write:
            (HERE / file).write_bytes(data)
        else:
            if not ((HERE / file).read_bytes() == data):
                raise AssertionError()
