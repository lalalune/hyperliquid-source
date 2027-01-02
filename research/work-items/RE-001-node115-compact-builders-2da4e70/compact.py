"""RE-001 #3906. Match string-key builders to the value readers at their callers."""
from pathlib import Path
import argparse
import json
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-text-builders-2dacee0'))
from builders import BCMP, FIXED, FREE, RESUME, c, check_cie, edge, fde_extents, helper
from builders import imported, linked, resolve, sha, unwind
from levels import lea

# Value, caller and site, then helper entry points including the sort slot and referent.
CASES = {
    0x2d9ebd0: ('u64', 0x27a3f90, 0x27a4124,
                0x24d0140, 0x26cafc0, 0x2324c00, 0x239ee80, 0x64e81d8, 0x36f5d80, 0x2de8f10, 0x2decf60),
    0x2d9fc50: ('map_rows::MarginMode', 0x27edb10, 0x27edcb7,
                0x24d1790, 0x26c68b0, 0x2324a70, 0x23a7510, 0x64e8228, 0x36f27c0, 0x2ddef00, 0x2de42c0),
    0x2da1060: ('u8', 0x278a770, 0x278a924,
                0x24d1790, 0x26c68b0, 0x2324a70, 0x23ade20, 0x64e8280, 0x36f7500, 0x2ddef00, 0x2de42c0),
    0x2da17b0: ('bool', 0x2794160, 0x2794314,
                0x24d1790, 0x26c68b0, 0x2324a70, 0x23a7e80, 0x64e82a0, 0x37028c0, 0x2ddef00, 0x2de42c0),
    0x2da4380: ('map_rows::Hint', 0x27dfa30, 0x27dfb8a,
                0x24d4fb0, 0x26cd490, 0x2324380, 0x23a8cc0, 0x64e8360, 0x3700d10, 0x2de10a0, 0x2de6c10),
    0x2da4e70: ('core::num::nonzero::NonZero<u32>', 0x27cd1a0, 0x27cd33f,
                0x24d5dc0, 0x26c7ec0, 0x23266c0, 0x23a0680, 0x64e8390, 0x36e3430, 0x2def2b0, 0x2df1340),
    0x2daa080: ('map_rows::KeywordHint', 0x27d4750, 0x27d48aa,
                0x24d56f0, 0x26d3e10, 0x23284c0, 0x23b9370, 0x64e84f0, 0x36f2070, 0x2ddc150, 0x2de0c80),
}


def anchors(t):
    for src, site, dest in [
        (0x27a3f90, 0x27a4097, 0x1d772e0),
        (0x278a770, 0x278a88c, 0x1df1480),
        (0x2794160, 0x279427c, 0x1e3e5e0),
        (0x27cd1a0, 0x27cd2be, 0x17c1880),
        (0x17c1880, 0x17c1b26, 0x17f9370),
        (0x27edb10, 0x27edbcd, 0x21e91a0),
        (0x21e91a0, 0x21e92fa, 0x2121af0),
        (0x21e91a0, 0x21e93e6, 0x1ff1840),
        (0x1ff1840, 0x1ff19fc, 0x28651b0),
        (0x28651b0, 0x28651c5, 0x1fa4630),
        (0x27dfa30, 0x27dfabd, 0x1ddddf0),
        (0x27d4750, 0x27d47dd, 0x1dd4ae0),
        (0x1ddddf0, 0x1dddf2c, 0x1e41b20),
        (0x1dd4ae0, 0x1dd4c1c, 0x1e41b20),
        (0x1ddddf0, 0x1dddfda, 0x25d7ab0),
        (0x1dd4ae0, 0x1dd4cca, 0x25d7ab0),
        (0x25d7ab0, 0x25d7b2f, 0x1e23620),
        (0x1e23620, 0x1e236e9, 0x25d3340),
    ]:
        edge(t, src, site, dest)
        print(hex(src), hex(site), 'calls', hex(dest))
    for ref, table, fmt, load, label in [
        (0x1d773e9, 0x6434a30, 0x26a1720, 0x26a172b, b'u64'),
        (0x1df1547, 0x641ffc0, 0x26a1be0, 0x26a1beb, b'u8'),
        (0x1e3e785, 0x64243c0, 0x26a16a0, 0x26a16ab, b'a boolean'),
        (0x17f943b, 0x6436110, 0x26a1680, 0x26a168b, b'a nonzero u32'),
    ]:
        if not (lea(t, ref) == table and t.rel[table+24] == fmt and fmt < load < t.fde[fmt]):
            raise AssertionError()
        literal = lea(t, load)
        if not (t.read(literal, len(label)) == label):
            raise AssertionError()
        if not (t.read(load+7, 5) == b'\xba' + struct.pack('<I', len(label))):
            raise AssertionError()
        print('formatter', hex(ref), hex(table), hex(fmt), hex(literal), label)
    for load, base, words in [
        (0x1fa485d, 0x643e188, 'normal noCross strictIsolated'),
        (0x25d340e, 0x6432c68, 'dateTime date string shortString hlPerp uInt uDecimal'),
    ]:
        if not (lea(t, load) == base):
            raise AssertionError()
        for i, word in enumerate(words.split()):
            pos = base + i*16
            if not (t.read(pos+8, 8) == struct.pack('<Q', len(word))):
                raise AssertionError()
            if not (t.read(t.rel[pos], len(word)) == word.encode()):
                raise AssertionError()
            print('variant', hex(load), hex(pos), hex(t.rel[pos]), word)


def controls(t, a, source, rel, expected):
    code = t.read(a, 424)
    for delta in (-1, 1):
        if not (not c.byte_progress.compare(source, t.read(a+delta, 424), rel)['relocation_qualified']):
            raise AssertionError()
    masked = {r['offset']+j for r in rel for j in range(4)}
    for i in range(424):
        flip = bytearray(code)
        flip[i] ^= 1
        if not (c.byte_progress.compare(source, flip, rel)['relocation_qualified'] == (i in masked)):
            raise AssertionError()
        if i in masked:
            if not (linked(a, flip, rel) != expected):
                raise AssertionError()
    for other in CASES.keys() - {a}:
        twin = t.read(other, 424)
        if not (c.byte_progress.compare(source, twin, rel)['relocation_qualified']):
            raise AssertionError()
        if not (linked(other, twin, rel) != expected):
            raise AssertionError()


def link_objects(directory, binary):
    objects = sorted(directory.glob(binary + '.map_rows.*.rcgu.o'))
    if not (len(objects) == 10):
        raise AssertionError()
    post = {}
    for path in objects:
        if not (path.with_suffix('.thin-lto-after-pm.bc').stat().st_size):
            raise AssertionError()
        obj = c.Obj(path)
        for func in obj.funcs:
            post.setdefault(func[0], []).append((obj, func))
    return post


def text_control(root, t, frames):
    import builders
    post = link_objects(root / 'link_text', 'retain_text')
    packet = (builders.HERE / 'census.json').read_bytes()
    print('text control census', sha(packet))
    doc = json.loads(packet)
    if not (doc['target_sha256'] == c.SHA):
        raise AssertionError()
    if not ([r['start'] for r in doc['windows']] == list(builders.CASES)):
        raise AssertionError()
    for row in doc['windows']:
        a = row['start']
        code = t.read(a, t.fde[a]-a)
        if not (sha(code) == row['target_body_sha256']):
            raise AssertionError()
        fields = row['relocations']
        targets = linked(a, code, fields)
        for i in (0, 1, 3, 5, 6, 7, 9):
            r = fields[i]
            dest = targets[i]
            if not (hex(dest) == r['destination']):
                raise AssertionError()
            if i == 6:
                dest = t.rel[dest]
                if not (hex(dest) == r['pointee']):
                    raise AssertionError()
            [(unit, func)] = post[r['symbol']]
            h = helper(t, unit, func, dest)
            miss = i in (3, 7) and 'Option' in builders.CASES[a][0]
            if not (h['status'] == ('length' if miss else 'qualified')):
                raise AssertionError()
            if i in (5, 6):
                if not (h['compiled'] == (375 if i == 5 else 277)):
                    raise AssertionError()
                h['lsda'] = unwind(t, unit, func, frames[dest])['lsda_hex']
                check_cie(t, unit, func, frames[dest])
            print('text control', hex(a), hex(dest), h)


def run(root):
    t = c.Target()
    print('node115', c.SHA)
    imported(t)
    anchors(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    four = sorted((root / 'four').glob('map_rows.*.rcgu.o'))
    if not (len(four) == 4):
        raise AssertionError()
    alternate = {}
    for path in four:
        if not (path.with_suffix('.thin-lto-after-pm.bc').stat().st_size):
            raise AssertionError()
        obj = c.Obj(path)
        for func in obj.funcs:
            if 'shrink_to' in func[0] and len(func[1]) == 334:
                if not (func[0] not in alternate):
                    raise AssertionError()
                alternate[func[0]] = obj, func
    if not (len(alternate) == len(CASES)):
        raise AssertionError()
    text_control(root, t, frames)
    post = link_objects(root / 'link', 'retain')
    pairs, destinations, unwind_tables = set(), set(), {}
    public, models = {}, {}
    files = sorted(root.glob('map_rows.*.rcgu.o'))
    if not (len(files) == 6):
        raise AssertionError()
    for path in files:
        if not (path.with_suffix('.thin-lto-after-pm.bc').stat().st_size):
            raise AssertionError()
        o = c.Obj(path)
        exports = {s.name for s in o.st.iter_symbols() if s['st_info']['bind'] != 'STB_LOCAL'}
        for f in o.funcs:
            if f[0] in exports:
                if not (f[0] not in public):
                    raise AssertionError()
                public[f[0]] = o, f
            if f[0].startswith('_RINvNtC') and 'small_map5build5build' in f[0]:
                name = c.demangle([f[0]])[0]
                if not (name not in models):
                    raise AssertionError()
                models[name] = o, f
    if not (len(models) == len(CASES)):
        raise AssertionError()
    pool, rows = bytearray(), []
    for a, (value, caller, site, shrink, insert, drop, tree, slot, drift, vector, deque) in CASES.items():
        edge(t, caller, site, a)
        name = f'small_map::build::build::<alloc::string::String, {value}>'
        o, f = models[name]
        if not (frames[a]['end'] == t.fde[a] == a+len(f[1]) == a+424):
            raise AssertionError()
        rel, code = c.rows_for(f), t.read(a, 424)
        result = c.byte_progress.compare(f[1], code, rel)
        if not (result['relocation_qualified'] and result['equal_non_relocation_bytes'] == 380):
            raise AssertionError()
        counts, bad, _ = c.operand_check(t, o, f, a)
        if not (not bad and t.rel[slot] == drift):
            raise AssertionError()
        expected = [shrink, insert, BCMP, drop, FREE, tree, slot, vector, RESUME, deque, RESUME]
        if not (linked(a, code, rel) == expected):
            raise AssertionError()
        print(hex(caller), hex(site), 'calls', hex(a), hex(a+424), name)
        print(sha(f[1]), sha(code), 'raw', result['raw_equal_bytes'], 'outside 380')
        if not (t.read(a+0xbf, 4) == bytes.fromhex('4983c520')):
            raise AssertionError()
        if not (t.read(a+0x122, 4) == bytes.fromhex('4983ff40')):
            raise AssertionError()
        eh = unwind(t, o, f, frames[a])
        eh['cie_hex'] = check_cie(t, o, f, frames[a])
        print('FDE', hex(eh['fde']), 'CFI', eh['cfi_hex'], 'LSDA', eh['lsda_hex'])
        helpers = {}
        for r, dst, (_, k, sym, add) in zip(rel, expected, f[2], strict=True):
            if not (k == (9 if dst in (BCMP, FREE, slot) else 4) and add == -4):
                raise AssertionError()
            r['destination'] = hex(dst)
            if dst in (FREE, slot):
                r['pointee'] = hex(t.rel[dst])
            if dst in FIXED:
                if not (sym.name.endswith(FIXED[dst])):
                    raise AssertionError()
            else:
                owner, child = resolve(o, sym, public)
                r['symbol'] = child[0]
                d = drift if dst == slot else dst
                h = helper(t, owner, child, d)
                if not (h['status'] == ('length' if dst in (shrink, tree, slot) else 'qualified')):
                    raise AssertionError()
                if dst == shrink:
                    if not (len(child[1]) == 348):
                        raise AssertionError()
                    alt, func = alternate.pop(child[0])
                    if not (c.demangle([func[0]]) == [
                        f'<alloc::collections::vec_deque::VecDeque<(alloc::string::String, {value})>>::shrink_to']):
                        raise AssertionError()
                    check = helper(t, alt, func, d)
                    if not (check['status'] == 'qualified'):
                        raise AssertionError()
                    print('four units', hex(d), check)
                [(unit, callee)] = post[child[0]]
                check = helper(t, unit, callee, d)
                if not (check['status'] == 'qualified'):
                    raise AssertionError()
                pairs.add((child[0], d))
                destinations.add(d)
                if dst in (shrink, tree, slot):
                    eh2 = unwind(t, unit, callee, frames[d])
                    check_cie(t, unit, callee, frames[d])
                    if not (unwind_tables.setdefault(d, eh2['lsda_hex']) == eh2['lsda_hex']):
                        raise AssertionError()
                    check['lsda'] = eh2['lsda_hex']
                print('link', hex(d), check)
                helpers[hex(d)] = h
                print('helper', hex(d), h['compiled'], h['linked'], h['status'], h.get('raw'))
        print('offset:type:disp:destination', *(f"{r['offset']}:{r['type']}:{d-a-r['offset']-4}:{hex(d)}"
                                               for r, d in zip(rel, expected, strict=True)))
        controls(t, a, f[1], rel, expected)
        rows.append(dict(start=a, end=t.fde[a], component='foundation', dependency=None, caller=hex(caller),
                         call_site=hex(site), symbol='SmallMap 32-byte row layout '+name, rust_symbol=name,
                         offset=len(pool), body_sha256=sha(f[1]), target_body_sha256=sha(code), unwind=eh,
                         comparison=result, raw_equal_bytes=result['raw_equal_bytes'], operands=dict(counts),
                         helpers=helpers, relocations=rel))
        pool.extend(f[1])
    print('linked helper pairs', len(pairs), 'destinations', len(destinations),
          'LSDA', len(unwind_tables), sum(len(s)//2 for s in unwind_tables.values()))
    if not ((len(pairs), len(destinations), len(unwind_tables)) == (45, 39, 19)):
        raise AssertionError()
    if not (not alternate):
        raise AssertionError()
    for i in (5, 6):
        if not (len({r['relocations'][i]['symbol'] for r in rows}) == len(CASES)):
            raise AssertionError()
        if not (len({r['relocations'][i]['destination'] for r in rows}) == len(CASES)):
            raise AssertionError()
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=len(rows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows),
               unique_bodies=len({w['body_sha256'] for w in rows}), windows=rows)
    print('rejected 14 shifts, 2968 flips with destination checks and 42 other-body substitutions')
    print('totals', len(pool), doc['raw_equal_bytes'], 'LSDA', sum(len(w['unwind']['lsda_hex'])//2 for w in rows))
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
