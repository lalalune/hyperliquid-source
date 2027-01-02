"""RE-001 #3906. Compare the shared 72-byte reference-oracle row builder."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-compact-builders-2da4e70'))
from compact import BCMP, FIXED, FREE, RESUME, c, check_cie, edge, fde_extents, helper
from compact import imported, lea, link_objects, linked, resolve, sha, unwind
from builders import PANIC

A = 0x2da2310
NAME = 'small_map::build::build::<alloc::string::String, alt_state_decode::votes::UnvalidatedReferenceOracleConfigChange>'
CALLS = [(0x27c7dd0, 0x27c7f4e), (0x27d1260, 0x27d14a8), (0x27d74b0, 0x27d76bb), (0x281e590, 0x281e7fb)]
SHRINK, INSERT, DROP, TREE = 0x24d1e70, 0x26d2f10, 0x2324950, 0x23ba370
SLOT, SORT, VECTOR, DEQUE = 0x64e82d0, 0x36fa7d0, 0x2deab40, 0x2dee1c0
EXPECTED = [SHRINK, INSERT, BCMP, DROP, FREE, TREE, SLOT, VECTOR, RESUME, DEQUE, RESUME, PANIC]


def paths(t):
    for src, site, dst in [
        (0x1e11970, 0x1e11dec, 0x2d8eb70), (0x2d8eb70, 0x2d8eda5, 0x27c7dd0),
        (0x2d8eb70, 0x2d8ec61, 0x27d74b0), (0x27c7dd0, 0x27c7ebe, 0x1dbe040),
        (0x1dbe040, 0x1dbe0d1, 0x1ecafc0), (0x27d74b0, 0x27d7567, 0x1de0150),
        (0x1de0150, 0x1de03a2, 0x1ecafc0), (0x213e700, 0x213ebde, 0x2125830),
        (0x2125830, 0x2125880, 0x1fda8d0), (0x1fda8d0, 0x1fda985, 0x27d1260),
        (0x27d1260, 0x27d1364, 0x21f1440), (0x21f1440, 0x21f1614, 0x2062270),
        (0x2181100, 0x21815da, 0x2124520), (0x2124520, 0x2124563, 0x1fcc080),
        (0x1fcc080, 0x1fcc106, 0x281e590), (0x281e590, 0x281e691, 0x21ef360),
        (0x21ef360, 0x21ef5c2, 0x2100f20),
        *((src, site, A) for src, site in CALLS),
    ]:
        edge(t, src, site, dst)
        print(hex(src), hex(site), 'calls', hex(dst))
    for src, reader, element, call, unwind_site in [
        (0x278e8f0, 0x278e9f1, 0x21e6c70, 0x278eb5b, 0x278ebd8),
        (0x2792d30, 0x2792e6e, 0x1983790, 0x2792f7c, 0x2793100),
        (0x2794d60, 0x2794e64, 0x21e2bb0, 0x2794fa8, 0x279501d),
        (0x27dadb0, 0x27daeca, 0x2648d20, 0x27dafae, 0x27db0df),
        (0x2818dd0, 0x2818eb5, 0x1b76050, 0x2818fb9, 0x28190ea),
    ]:
        edge(t, src, reader, element)
        edge(t, src, call, A)
        edge(t, src, unwind_site, 0x277b800)
        print('additional caller', *map(hex, (src, reader, element, call, A, unwind_site, 0x277b800)))
    vote = b'struct variant VoteGlobalAction::SetReferenceOracleConfig with 3 elements'
    row = b'struct UnvalidatedReferenceOracleConfigChange with 5 elements'
    for site, label in [(0x1e126d2, vote), (0x213ece7, vote), (0x1ecb7e3, row), (0x206238a, row),
                        (0x2181716, vote), (0x210104c, row)]:
        ptr = lea(t, site)
        if not (t.read(ptr+8, 8) == struct.pack('<Q', len(label))):
            raise AssertionError()
        if not (t.read(t.rel[ptr], len(label)) == label):
            raise AssertionError()
        print(hex(site), hex(ptr), hex(t.rel[ptr]), label)
    if not (t.read(0x27d1286, 7) == bytes.fromhex('4881fa') + struct.pack('<I', (1 << 20)//72)):
        raise AssertionError()
    if not (t.read(A+0xbe, 4) == bytes.fromhex('4983c548')):
        raise AssertionError()
    if not (t.read(A+0x123, 4) == bytes.fromhex('4983fc40')):
        raise AssertionError()
    if not (t.read(DROP+0x20, 4) == bytes.fromhex('4983c648')):
        raise AssertionError()
    if not (t.read(DROP+0x42, 2) == bytes.fromhex('7edc')):
        raise AssertionError()
    if not (t.rel[SLOT] == SORT and t.rel[0x64e59e0] == 0x36fb850):
        raise AssertionError()


def units(directory, count):
    files = sorted(directory.glob('map_rows.*.rcgu.o'))
    if not (len(files) == count):
        raise AssertionError()
    for path in files:
        if not (path.with_suffix('.thin-lto-after-pm.bc').stat().st_size):
            raise AssertionError()
        yield c.Obj(path)


def nested(t, root, post, owner, fn, dst, targets, frames):
    # Resolve from the actual relocation, including the upstream monomorphization.
    offsets = {TREE: (23, 209, 347, 367), SORT: (192, 266), DEQUE: (8,)}
    for (off, _, sym, _), address in zip(fn[2], targets, strict=True):
        if off not in offsets[dst]:
            continue
        d = t.rel[address] if address == 0x64e59e0 else address
        if d == 0x36fb850:
            if not (sym.name not in post):
                raise AssertionError()
            [path] = (root / 'link').glob('retain.alt_state_decode-*.rcgu.o')
            unit = c.Obj(path)
            [child] = [g for g in unit.funcs if g[0] == sym.name]
            if not ('FromIterator' in c.demangle([child[0]])[0]):
                raise AssertionError()
            # Negative control. Builder sort passes the mask at this address,
            # but its comparator's inner sort would be bound to another VA.
            [(wrong_unit, wrong)] = [pair for name, pairs in post.items()
                            if 'OracleConfigChange' in name and 'driftsort_main' in name
                            for pair in pairs if len(pair[1][1]) == 278]
            masked = c.rows_for(wrong)
            if not (helper(t, wrong_unit, wrong, d)['status'] == 'qualified'):
                raise AssertionError()
            if not (linked(d, t.read(d, 278), masked)[2] == 0x3e6f080):
                raise AssertionError()
            if not (linked(SORT, t.read(SORT, 278), masked)[2] == 0x3e36af0):
                raise AssertionError()
            print('rejected builder sort substitution', hex(SORT), hex(d))
        elif isinstance(sym['st_shndx'], int):
            unit, child = resolve(owner, sym, {})
        else:
            [(unit, child)] = post[sym.name]
        outcome = helper(t, unit, child, d)
        if d in (0x36fb850, 0x2431a80):
            if not (outcome['status'] == 'length'):
                raise AssertionError()
        else:
            if not (outcome['status'] == 'qualified'):
                raise AssertionError()
            if frames[d]['lsda'] is not None:
                outcome['unwind'] = unwind(t, unit, child, frames[d])
                check_cie(t, unit, child, frames[d])
        print('child', hex(dst), off, hex(d), c.demangle([child[0]])[0], outcome)


def run(root):
    t = c.Target()
    print('node115', c.SHA)
    imported(t)
    paths(t)
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    post = link_objects(root / 'link', 'retain')
    public, models = {}, []
    for unit in units(root, 4):
        exports = {s.name for s in unit.st.iter_symbols() if s['st_info']['bind'] != 'STB_LOCAL'}
        for fn in unit.funcs:
            if fn[0] in exports:
                if not (fn[0] not in public):
                    raise AssertionError()
                public[fn[0]] = unit, fn
            if 'OracleConfigChange' in fn[0] and c.demangle([fn[0]])[0] == NAME:
                models.append((unit, fn))
    [(obj, f)] = models
    if not (frames[A]['end'] == t.fde[A] == A+len(f[1]) == A+432):
        raise AssertionError()
    code = t.read(A, len(f[1]))
    rel = c.rows_for(f)
    result = c.byte_progress.compare(f[1], code, rel)
    if not (result['relocation_qualified'] and result['equal_non_relocation_bytes'] == 384):
        raise AssertionError()
    counts, bad, _ = c.operand_check(t, obj, f, A)
    if not (not bad and linked(A, code, rel) == EXPECTED):
        raise AssertionError()
    print(hex(A), hex(t.fde[A]), NAME)
    print(sha(f[1]), sha(code), 'raw', result['raw_equal_bytes'], 'outside 384')
    eh = unwind(t, obj, f, frames[A])
    eh['cie_hex'] = check_cie(t, obj, f, frames[A])
    print('FDE', hex(eh['fde']), 'CFI', eh['cfi_hex'], 'LSDA', eh['lsda_hex'])
    drops = [(o, g) for o in units(root / 'drop', 6) for g in o.funcs if 'OracleConfigChange' in g[0]]
    helpers = {}
    for r, dst, (_, k, sym, add) in zip(rel, EXPECTED, f[2], strict=True):
        if not (k == (9 if dst in (FREE, SLOT, PANIC, BCMP) else 4) and add == -4):
            raise AssertionError()
        r['destination'] = hex(dst)
        if k == 9 and dst != BCMP:
            r['pointee'] = hex(t.rel[dst])
        print(r['offset'], k, add, dst-A-r['offset']-4, hex(dst))
        if dst in FIXED:
            if not (sym.name.endswith(FIXED[dst])):
                raise AssertionError()
            continue
        owner, child = resolve(obj, sym, public)
        name = c.demangle([child[0]])[0]
        if not ('UnvalidatedReferenceOracleConfigChange' in name):
            raise AssertionError()
        r['symbol'] = name
        d = SORT if dst == SLOT else dst
        h = helper(t, owner, child, d)
        if not (h['status'] == ('length' if d in (TREE, SORT, VECTOR, DROP) else 'qualified')):
            raise AssertionError()
        print('local', hex(d), h)
        if d in (VECTOR, DROP):
            pairs = [(u, g) for u, g in drops if c.demangle([g[0]])[0] == name]
            if not (pairs and len({g[1] for u, g in pairs}) == 1):
                raise AssertionError()
            for u, g in pairs:
                if not (linked(d, t.read(d, t.fde[d]-d), c.rows_for(g)) == [FREE]*len(g[2])):
                    raise AssertionError()
                if not (all(s.name == '_rjem_sdallocx' and k == 9 and a == -4 for _, k, s, a in g[2])):
                    raise AssertionError()
        else:
            pairs = post[child[0]]
            if not (len(pairs) == 1):
                raise AssertionError()
        for u, g in pairs:
            aux = helper(t, u, g, d)
            if not (aux['status'] == 'qualified'):
                raise AssertionError()
        if d == DROP:
            altered = bytearray(t.read(DROP, 84))
            altered[0x42] = 0x74  # JE skips only a zero capacity.
            if not (not c.byte_progress.compare(g[1], altered, c.rows_for(g))['relocation_qualified']):
                raise AssertionError()
            print('rejected JE replacing JLE at', hex(DROP+0x42))
        if d in (SHRINK, TREE, SORT, DEQUE):
            aux['unwind'] = unwind(t, u, g, frames[d])
            check_cie(t, u, g, frames[d])
        if d in (TREE, SORT, DEQUE):
            targets = linked(d, t.read(d, t.fde[d]-d), c.rows_for(g))
            if not (targets == {
                TREE: [0x22c3550, 0x64df480, 0x1d209d0, FREE, INSERT, 0x64df490, 0x64e59e0, 0x2431a80, RESUME],
                SORT: [0x64df498, 0x64df480, 0x3e36af0, FREE, 0x64df498, 0x36d5750, RESUME],
                DEQUE: [0x24fccd0, FREE, FREE, RESUME],
            }[d]):
                raise AssertionError()
            nested(t, root, post, u, g, d, targets, frames)
            print('nested', *map(hex, targets))
        print('auxiliary', hex(d), len(pairs), aux)
        helpers[hex(d)] = dict(local=h, auxiliary=aux)
    if not (len(helpers) == 7):
        raise AssertionError()
    for delta in (-1, 1):
        if not (not c.byte_progress.compare(f[1], t.read(A+delta, len(code)), rel)['relocation_qualified']):
            raise AssertionError()
    masked = {r['offset']+j for r in rel for j in range(4)}
    for i in range(len(code)):
        flip = bytearray(code)
        flip[i] ^= 1
        if not (c.byte_progress.compare(f[1], flip, rel)['relocation_qualified'] == (i in masked)):
            raise AssertionError()
        if i in masked:
            if not (linked(A, flip, rel) != EXPECTED):
                raise AssertionError()
    same = [a for a in t.bylen[len(code)] if 0x2d90000 <= a < 0x2dc0000]
    if not ([a for a in same if c.byte_progress.compare(
        f[1], t.read(a, len(code)), rel)['relocation_qualified']] == [A]):
        raise AssertionError()
    print('qualified only at', hex(A), 'among', len(same), '432-byte FDEs in [0x2d90000,0x2dc0000)')
    print('rejected two shifts and 432 flips with destination checks')
    row = dict(start=A, end=t.fde[A], component='foundation', dependency=None, caller=hex(CALLS[0][0]),
               call_site=hex(CALLS[0][1]), symbol='SmallMap oracle change '+NAME, rust_symbol=NAME,
               offset=0, body_sha256=sha(f[1]), target_body_sha256=sha(code), unwind=eh,
               comparison=result, raw_equal_bytes=result['raw_equal_bytes'], operands=dict(counts),
               helpers=helpers, relocations=rel)
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=1, bytes_total=len(code),
               raw_equal_bytes=row['raw_equal_bytes'], unique_bodies=1, windows=[row])
    return {'bodies.bin': f[1], 'census.json': (json.dumps(doc, indent=2)+'\n').encode()}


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
