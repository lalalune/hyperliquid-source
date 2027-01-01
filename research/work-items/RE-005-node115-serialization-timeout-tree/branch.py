"""RE-005 #3929. Follow the timed-vote tree under a second ThinLTO link."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
C = 'RE-005-node115-serialization-header-certs'
sys.path.insert(0, str(Path.cwd()/'research/work-items'/C))
import certs as c
from certs import ROOT, TIME, FREE, RESUME, h, v, three, check, sha

TREE, BULK, COLLECT = 0x23a49e0, 0x1d1a460, 0x22c7c30
OUTER, INNER = 0x4f3ada0, 0x4f42f20
SORTS = {OUTER: 0x4fa2c00, INNER: 0x4f8c880}
QUICK = {0x64eb3a8: 0x4e71d90, 0x64eb2f8: 0x4e694d0}
SLOTS = c.GOT | {k: ('quicksort', u) for k, u in QUICK.items()} | {0x64e5330: ('driftsort_main', INNER)}


def graph(r):
    old = r.wide.graph(0)
    cmp, copy = 0x64dfb50, 0x64df508
    return {
        TIME: c.GRAPH[TIME],
        **{a: [k, cmp, cmp, cmp, copy, k, k, copy, cmp, cmp, k]
           for a, k in zip(SORTS.values(), QUICK, strict=True)},
        TREE: [COLLECT, 0x64df480, BULK, FREE, 0x26ca5e0, 0x64df490, 0x64e5330, FREE, RESUME],
        COLLECT: old[0x22c8f60],
        BULK: old[0x1ce3230],
        0x231e050: old[0x231e050],
        0x231dc90: old[0x231dc90],
        0x26ca5e0: [0x64dfb50],
        **{a: [0x64df498, 0x64df480, dst, FREE, 0x64df498, FREE, RESUME] for a, dst in SORTS.items()}
    }


SMALL, PIVOT = 0x541ba50, 0x4e68420
SLOTS.update({0x64dfb58: ('panic_on_ord_violation', 0x1686060),
              0x64df6b8: ('panic_fmt', 0x1680e80), 0x64df570: ('slice_index_fail', 0x16817e0)})


def trace(t, slots, funcs, r, ref):
    cmp, copy = 0x64dfb50, 0x64df508
    edges = graph(r) | {SMALL: [cmp]*9+[0x64dfb58, copy, RESUME], PIVOT: [cmp, cmp]}
    for drift, slot in zip(SORTS.values(), QUICK, strict=True):
        edges[QUICK[slot]] = [SMALL, cmp, PIVOT, cmp, cmp, copy, slot, cmp, copy, drift,
                              0x91885c, 0x649db48, 0x64df6b8, 0x649db60, 0x64df570]
    name, = [s for o, i, s in funcs if '7TimeoutNt' in s and '6decode' in s]
    todo = [(TIME, name)]
    seen = set()
    rows = {}
    for a, name in todo:
        name = name.removeprefix('.text.').removeprefix('unlikely.')
        if (a, name) in seen:
            continue
        seen.add((a, name))
        if a in rows:
            check(a in (0x26ca5e0, SMALL, PIVOT), 'unexpected twin')
        o, i = r.get(funcs, name)
        b = o.section(i)
        n = t.fdes[a]['range']
        check(t.table[a] == t.fdes[a]['fde'], 'index')
        check(len(b) == n, 'length '+hex(a))
        z = t.body(a, n)
        ins = h.decode(z)
        fields = list(h.bundle['relocations'](o, i))
        pc = {p+x.size-4: x for p, x in ins.items() if 'rip' in x.op_str or
              x.mnemonic == 'call' and x.imm_size == 4}
        for x, (_, _, _, idx), dst in zip(fields, o.rel.get(i, []), edges[a], strict=True):
            off, sym = x['offset'], x['symbol']
            op = pc.pop(off)
            check(x['width'] == 4 and x['addend'] == -4, 'field')
            x.update(destination=hex(dst), instruction=op.bytes.hex())
            if x['type'] == 2:
                check(op.mnemonic == 'lea' and op.disp_size == 4, 'PC32')
                if a == TIME:
                    check(dst == 0x2935960 and '7timeout3row' in sym, 'callback')
                else:
                    x['data'] = r.wide.data_ref(t, slots, funcs, o, i, idx, dst, a, ins)
                continue
            if x['type'] == 9:
                check(op.disp_size == 4, 'GOT')
                if dst in c.IMPORTS:
                    x['dynsym'] = c.imported(t, dst, sym)
                    continue
                role, target = (r.wide.SLOTS | SLOTS)[dst]
                check(role in sym and slots[dst] == target and target in t.fdes, 'binding')
                x['resolved'] = hex(target)
                if target not in edges:
                    continue
                dst = target
            else:
                check(x['type'] == 4 and op.mnemonic == 'call' and op.imm_size == 4, 'direct')
                if dst == RESUME:
                    check(sym == '_Unwind_Resume', 'resume')
                    continue
            if dst in edges:
                todo.append((dst, sym))
            else:
                check(a == TIME and dst in t.fdes, 'frontier')
        if a == PIVOT:
            check(sorted(pc) == [59, 81, 107] and all(x.mnemonic == 'call' and x.operands[0].imm == 0
                                                     for x in pc.values()), 'fixed recursive calls')
        else:
            check(not pc, 'uncovered references')
        row = dict(start=hex(a), size=n, fde=hex(t.table[a]), body=b.hex(), sha256=sha(b),
                   target_sha256=sha(z), symbol=name, relocations=fields, **h.frame['extract_frame'](o, i),
                   **three['check_body'](a, b, z, fields))
        h.frame['verify_records'](dict(target=r.TARGET, windows=1, rows=[row]), t)
        if a in ref:
            check(row['body'] == ref[a]['body'], 'same code')
        if a in rows:
            check(rows[a]['body'] == row['body'] and rows[a]['relocations'] == fields, 'shared body')
            rows[a]['alias'] = name
        else:
            rows[a] = row
    check(rows.keys() == edges.keys(), 'closure')
    return rows


def link(out, src, lib, jem, constrained):
    out.mkdir()
    for filename in ['libwire.rlib', 'libbincode_fork.rlib', 'libnode.rlib', 'libsupport.rlib', 'libtrees.rlib', 'main.rs']:
        shutil.copyfile(src/filename, out/filename)
    opts = ['-Cllvm-args=-max-phi-entries-increase-after-removing-empty-block=0'] if constrained else []
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
                    '-Csymbol-mangling-version=v0', '-Ccodegen-units=4', '-Clto=thin', '-Csave-temps',
                    '--emit=link', *opts, '--extern', 'chrono='+str(lib), '-Ldependency='+str(lib.parent),
                    '--extern', 'tikv_jemallocator='+str(jem), '-Ldependency='+str(jem.parent),
                    '--extern', 'node=libnode.rlib', '-Ldependency=.', 'main.rs'], cwd=out, check=True)
    return list(h.frame['collect_objs'](out))


def compile_branch(out, src, lib, jem, units):
    out.mkdir()
    for filename in ['libwire.rlib', 'libbincode_fork.rlib', 'main.rs']:
        shutil.copyfile(src/filename, out/filename)
    unit = (src/'node.rs').read_text()
    check(unit.count('pub fn roots() {') == 1, 'root selection')
    unit = unit.replace('pub fn roots() {', 'pub fn roots() { std::hint::black_box(trees::tree as *const ());')
    support = (src/'support.rs').read_text()
    start = support.index('#[inline(never)]\npub fn host_sort')
    support = support[:start]+support[support.index('pub struct Timed', start):]
    (out/'support.rs').write_text(support)
    (out/'trees.rs').write_text("""use support::Timed;
#[inline(never)]
pub fn tree(rows: Vec<([u8; 20], Timed)>) -> std::collections::BTreeMap<[u8; 20], Timed> {
    rows.into_iter().collect()
}
""")
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
             '-Csymbol-mangling-version=v0', '-Adead_code', '--crate-type=rlib', '-Cembed-bitcode=yes',
             '-Ldependency='+str(lib.parent), '--extern', 'chrono='+str(lib)]
    unit = unit.replace('use support::{host_sort, Vote};', 'use support::Vote;')
    unit = unit.replace('std::hint::black_box(host_sort as *const ());', '')
    (out/'node.rs').write_text(unit)
    subprocess.run(flags+['--crate-name=support', '-Ccodegen-units=4', 'support.rs'], cwd=out, check=True)
    subprocess.run(flags+['--extern', 'support=libsupport.rlib', '-Ccodegen-units=5', 'trees.rs'],
                   cwd=out, check=True)
    subprocess.run(flags+['--extern', 'trees=libtrees.rlib', f'-Ccodegen-units={units}', '-Crelocation-model=pie',
                          '-Ldependency='+str(jem.parent),
                          '--extern', 'tikv_jemallocator='+str(jem), '--extern', 'wire=libwire.rlib',
                          '--extern', 'bincode_fork=libbincode_fork.rlib', '--extern', 'support=libsupport.rlib',
                          'node.rs'], cwd=out, check=True)


def join(t, slots, funcs, r, ref):
    tree = trace(t, slots, funcs, r, ref)
    head, = [f for f in funcs if '11BlockHeader' in f[2] and '6decode' in f[2]]
    # The certificate replay delegates its prior unmatched callees to gap.
    # Require its tree call to select precisely the body traced above.
    original, sizes = c.gap, c.GAPS

    def boundary(target, address, symbol, obj, section, size):
        if address == TREE:
            check(symbol == tree[TREE]['symbol'] and obj.section(section).hex() == tree[TREE]['body'],
                  'tree boundary')
            return tree[TREE]
        return original(target, address, symbol, obj, section, size)

    try:
        c.gap, c.GAPS = boundary, sizes | {c.Q: 984, TREE: 394}
        prior, frontier = c.trace(t, slots, (funcs, *head), r, False)
    finally:
        c.gap, c.GAPS = original, sizes
    check(sum(x is tree[TREE] for x in frontier) == 1, 'tree call')
    gaps = [x for x in frontier if x is not tree[TREE]]
    check({int(x['start'], 16) for x in gaps} == {c.Q, 0x2448aa0, 0x247e180, 0x2cd7d90}, 'remaining')
    rows = {int(row['start'], 16): row for row in prior}
    check(rows.keys() & tree.keys() == {TIME, 0x26ca5e0}, 'intersection')
    for a, row in rows.items():
        check(row['body'] == ref[a]['body'], 'retained '+hex(a))
        if a in tree:
            check(row['symbol'] == tree[a]['symbol'], 'shared symbol')
    return rows | tree, gaps


def capture(t, slots, jem, ref):
    r = v.placement(False)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        lib = r.chrono(out)
        src, alt = out/'source', out/'tree'
        base = c.build(src, lib, r, False, jem)
        check(v.header(t, h.LOW, base)['body'] == ref[h.LOW]['body'], 'prior header')
        compile_branch(out/'joint', src, lib, jem, 9)
        joint = link(out/'nine', out/'joint', lib, jem, False)
        rows, gaps = join(t, slots, joint, r, ref)
        compile_branch(alt, src, lib, jem, 16)
        funcs = link(out/'default', alt, lib, jem, False)
        separate = trace(t, slots, funcs, r, rows)
        head, = [(o, i, s) for o, i, s in funcs if '11BlockHeader' in s and '6decode' in s]
        o, i, s = head
        check(any(x['symbol'] == separate[TIME]['symbol'] and x['offset'] == 577
                  for x in h.bundle['relocations'](o, i)), 'timeout link')
        bad = [c.gap(t, h.LOW, s, o, i, 1687)]
        control = link(out/'limited', alt, lib, jem, True)
        head, = [f for f in control if '11BlockHeader' in f[2] and '6decode' in f[2]]
        root = v.header(t, h.LOW, (control, *head))
        check(root['body'] == ref[h.LOW]['body'], 'control header')
        for a, n in [(TIME, 1183), (TREE, 403), (BULK, 3372)]:
            sym = separate[a]['symbol']
            o, i = r.get(control, sym)
            if a == TIME:
                check(o.section(i).hex() == rows[TIME]['body'], 'control timeout')
            else:
                bad.append(c.gap(t, a, sym, o, i, n))
        return dict(target=r.TARGET, windows=len(rows), rows=list(rows.values()), rejected=gaps, controls=bad)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    buf = (ROOT/h.TARGET).read_bytes()
    check(sha(buf) == h.SHA, 'target')
    print('Linux x86-64 node #115', h.SHA)
    t = h.frame['Target'](buf)
    slots = {a: d for a, k, d in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')) if k == 8}
    jem = v.placement(True).wide.allocator(ROOT/'work/serialization-joint-allocator')
    ref = {int(x['start'], 16): x for x in json.loads((c.HERE/'records.json').read_bytes())['rows']}
    rec = capture(t, slots, jem, ref)
    check(rec == capture(t, slots, jem, ref), 'repeat')
    print(h.frame['verify_records'](rec, t))
    rows = rec['rows']
    for row in rows:
        b = bytes.fromhex(row['body'])
        three['controls'](t, row, b)
        print(row['start'], hex(int(row['start'], 16)+len(b)), row['raw_equal_bytes'], len(b),
              row['non_relocation_bytes'], len(row['relocations']))
    by_va = {int(row['start'], 16): row for row in rows}
    for a, twin in (SORTS.keys(), SORTS.values(), QUICK.values()):
        x, y = by_va[a], by_va[twin]
        check(x['body'] == y['body'] and x['target_sha256'] != y['target_sha256'], 'twins')
        three['require_failure'](lambda: three['check_body'](
            a, bytes.fromhex(x['body']), t.body(a, x['size']), y['relocations']))
    print('size raw fixed fields hashes', *(sum(row[k] for row in rows) for k in
          ('size', 'raw_equal_bytes', 'non_relocation_bytes')), sum(len(row['relocations']) for row in rows),
          len({row['sha256'] for row in rows}))
    for x in rec['rejected']+rec['controls']:
        print('reject', x['start'], x['size'], x['target_size'])
    raw = (json.dumps(rec, indent=1, sort_keys=True)+'\n').encode()
    path = HERE/'records.json'
    if args.write:
        path.write_bytes(raw)
    check(path.read_bytes() == raw, 'record drift')
    print(sha(raw), path.name)


if __name__ == '__main__':
    main()
