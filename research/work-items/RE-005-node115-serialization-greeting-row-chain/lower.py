"""RE-005 #3929. Follow the greeting proof callback to four scalar reads."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = Path.cwd()/'research/work-items/RE-005-node115-serialization-wide-maps'
sys.path.insert(0, str(BASE))
import wide
sys.path.insert(0, str(BASE.parent/'RE-005-node115-serialization-qc-sort-chain'))
import sort
import proof
from wide import ROOT, WI, PREFIX, CHAIN, h, three, check, sha, va

MAP, ROW, ADDR, SIG, LIMBS, WORD = 0x2dd25f0, 0x2455370, 0x2cd7d20, 0x2cd7830, 0x2cd7d90, 0x2cd7ac0
EXTRA = {ROW: [ADDR, SIG], ADDR: [], SIG: [LIMBS, LIMBS],
         LIMBS: [WORD]*4+[0x644f218, 0x64df830, 0x644f3a0, 0x64df848]}


def words():
    src = (WI/'RE-008-node115-consensus-signature-limbs/limbs.rs').read_text()
    collector = src[src.index('fn collect_into_array('):src.index('#[inline(never)]')]
    body = src[src.index('    if let Err(error)'):src.index('pub fn decode(')]
    body = body[:body.index('    #[cfg(upstream)]')]+body[body.index('    let mut words ='):]
    return collector+'''#[inline(never)]
fn read_words<R: Reader>(d: &mut DecoderImpl<R, Configuration>) -> Result<[u64; 4], DecodeError> {
'''+body


def build(out, jem, mode):
    app = out/wide.sources(out, 0)
    fork = out/'fork'
    shutil.copytree(WI/(PREFIX+'addr20-u64-decode')/'harness/bincode-fork/src', fork)
    lib = fork/'lib.rs'
    lib.write_text(lib.read_text()+(CHAIN/'roots.rs').read_text())
    de = fork/'de.rs'
    de.write_text(de.read_text().replace('impl Decode for u8 {\n    #[inline(never)]',
                                        'impl Decode for u8 {\n    #[inline(always)]'))
    roots = 'std::hint::black_box(bincode_fork::slow_paths());'
    if mode != 'unretained':
        roots = 'std::hint::black_box(pair::read_sig::<SliceReader> as *const ());'+roots
    app.write_text(app.read_text().replace('fn main() {', 'fn main() {'+roots))
    pair = out/'pair.rs'
    src = pair.read_text()
    dec = (WI/(PREFIX+'addr20-signature-decode')/'harness/records.rs').read_text()
    helper = dec[dec.index('type Dec'):dec.index('/// Stand-in')]
    body = words()
    if mode == 'separate':
        body = ('pub mod words { use super::*;\n'+body.replace('fn read_words', 'pub fn read_words')
                +'}\nuse words::read_words;\n')
    src = src[:src.index('    let addr = decode_u8_array(d)?;')]+'''    Ok((Addr::decode(d)?.0.0, field(d)?))

'''+src[src.index('}\npub mod vecs'):]
    pair.write_text(src+'\n'+helper+(HERE/'row.rs').read_text()+'\n'+body)
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
             '-Csymbol-mangling-version=v0', '-Clto=thin']
    subprocess.run(flags+['--crate-type=rlib', '--crate-name=bincode_fork', 'fork/lib.rs'], cwd=out, check=True)
    shared = out/'support.rs'
    source = shared.read_text()
    split = source.index('#[inline(never)]\npub fn tree')
    first = source[:split].replace('type Value = Proof;', 'type Value = Signature;')
    shared.write_text(first)
    (out/'trees.rs').write_text('''use support::Proof;
type Value = Proof;
type Row96 = ([u8; 20], Value);
''' + source[source.index('#[inline(never)]\npub fn push'):] + '''
#[inline(never)]
pub fn signature_tree(rows: Vec<([u8; 20], support::Signature)>)
    -> std::collections::BTreeMap<[u8; 20], support::Signature> {
    rows.into_iter().collect()
}
''')
    app.write_text(app.read_text().replace('support::push', 'trees::push').replace('support::tree', 'trees::tree')
                   .replace('fn main() {', '''fn main() {
    std::hint::black_box(support::push as *const ());
    std::hint::black_box(trees::signature_tree as *const ());'''))
    subprocess.run(flags+['--crate-type=rlib', '--crate-name=support', '-Ccodegen-units=3',
                          'support.rs'], cwd=out, check=True)
    subprocess.run(flags+['--extern', 'support=libsupport.rlib', '--crate-type=rlib',
                          '--crate-name=trees', '-Ccodegen-units=6', 'trees.rs'], cwd=out, check=True)
    flags.extend(['--extern', 'trees=libtrees.rlib'])
    subprocess.run(flags+['--crate-name=node', '-Ccodegen-units=16', '-Csave-temps',
                          '--extern', 'tikv_jemallocator='+str(jem), '-Ldependency='+str(jem.parent),
                          '--extern', 'bincode_fork=libbincode_fork.rlib', '--extern', 'support=libsupport.rlib',
                          app.name], cwd=out, check=True)
    return list(h.frame['collect_objs'](out))


def get(objs, name):
    (o, i), = [(o, i) for o, i, s in objs if s == name]
    return o, i


def entry(objs):
    name, = [s for o, i, s in objs if '6Proofs' in s and '6Decode6decode' in s and len(o.section(i)) == 453]
    return name


def location(t, slots, objs, o, ref, dst):
    file, path, line, col = {
        0x644f218: (0x437b43, 'impls', 499, 20),
        0x644f3a0: (0x434850, 'decoder', 93, 13),
    }[dst]
    text = f'z_forks/bincode-fork/src/de/{path}.rs'.encode()
    check(slots[dst] == file and va(t, file, len(text)) == text and
          va(t, dst+8, 16) == struct.pack('<QII', len(text), line, col), 'node Location')
    sec = o.syms[ref][2]
    (off, kind, add, sym), = o.rel[sec]
    ptr, size, ln, column = struct.unpack('<QQII', o.section(sec))
    name = three['symbol'](objs, o, sym)[3][:size]
    check((off, kind, add, ptr, name) == (0, 1, 0, 0, b'pair.rs'), 'object Location')
    return dict(source=(name.decode(), ln, column), target=(text.decode(), line, col))


def trace(t, slots, objs):
    ref = json.loads((BASE/'records.json').read_text())
    check(ref['target']['sha256'] == h.SHA, 'reference')
    prior = {int(r['start'], 16): r for r in ref['builds'][hex(MAP)]['rows']}
    edges = wide.graph(0) | EXTRA
    check(prior.keys() == edges.keys()-EXTRA.keys(), 'baseline')
    todo, rows, names, starts = [(MAP, entry(objs))], {}, {}, []
    while todo:
        a, name = todo.pop()
        if name in names.setdefault(a, []):
            continue
        check(not names[a] or a in (0x26c75f0, 0x5822700), 'same object symbol '+hex(a))
        names[a].append(name)
        o, i = get(objs, name)
        b = o.section(i)
        n = t.fdes[a]['range']
        z = t.body(a, n)
        rels = list(h.bundle['relocations'](o, i))
        check(t.table[a] == t.fdes[a]['fde'], 'FDE index')
        if a not in edges:
            check(a in (proof.WRAP, proof.TREE) and 'driftsort_main' in name, 'sort entry')
            starts.append((a, name))
            continue
        check(len(b) == n, 'length '+hex(a))
        if a in prior:
            check(sha(b) == prior[a]['sha256'] and sha(z) == prior[a]['target_sha256'], 'baseline '+hex(a))
        ins = h.decode(z)
        pc = {p+x.size-4: x for p, x in ins.items() if 'rip' in x.op_str
              or x.mnemonic == 'call' and x.imm_size == 4}
        for r, (_, _, _, idx), dst in zip(rels, o.rel.get(i, []), edges[a], strict=True):
            x = pc.pop(r['offset'])
            check(r['width'] == 4 and r['addend'] == -4, 'relocation')
            r.update(destination=hex(dst), instruction=x.bytes.hex())
            sym = r['symbol']
            if r['type'] == 9:
                check(x.disp_size == 4, 'GOTPCREL')
                if dst in wide.EXTERNAL:
                    check(wide.EXTERNAL[dst] == sym, 'import')
                    continue
                role, addr = wide.SLOTS[dst]
                check(role in sym and slots[dst] == addr and addr in t.fdes, 'GOT slot')
                r['resolved'] = hex(addr)
                if addr not in edges and role != 'driftsort_main':
                    continue
                dst = addr
            elif r['type'] == 2:
                check(x.mnemonic == 'lea' and x.disp_size == 4, 'PC32')
                if dst != ROW:
                    if a == LIMBS:
                        r['data'] = location(t, slots, objs, o, idx, dst)
                    elif a == wide.VECTORS[0]:
                        r['data'] = wide.location(t, slots, objs, o, idx, dst, 0)
                    else:
                        r['data'] = wide.data_ref(t, slots, objs, o, i, idx, dst, a, ins)
                    continue
            else:
                check(r['type'] == 4 and x.bytes[0] == 0xe8, 'PLT32')
                if dst == 0x63f0a50:
                    check(sym == '_Unwind_Resume', 'resume')
                    continue
                check(dst in edges, 'call')
            todo.append((dst, sym.removeprefix('.text.')))
        check(not pc, 'remaining PC operands')
        row = dict(start=hex(a), size=n, fde=hex(t.table[a]), symbols=names[a],
                   sha256=sha(b), target_sha256=sha(z), relocations=rels,
                   **h.frame['extract_frame'](o, i), **three['check_body'](a, b, z, rels))
        if a in rows:
            check(rows[a] == (b, row), 'merged symbol')
        rows[a] = (b, row)
    check(rows.keys() == edges.keys() and len(starts) == 2, 'coverage')
    sorts = sort.sorts(t, slots, objs, starts, proof.graph(), proof.BINDINGS)
    check(rows.keys().isdisjoint(sorts), 'sort overlap')
    prior_sorts = json.loads((sort.HERE/'proof.json').read_text())
    for prior in prior_sorts['rows']:
        a = int(prior['start'], 16)
        if a in sorts:
            r = sorts[a][1]
            check(all(prior[k] == r[k] for k in ('sha256', 'target_sha256', 'size')), 'prior sort')
            for x, y in zip(r['relocations'], prior['relocations'], strict=True):
                check(all(x.get(k) == y.get(k) for k in ('offset', 'type', 'destination', 'resolved')),
                      'sort placement')
    return rows | sorts


def capture(t, slots, jem):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        rows = trace(t, slots, build(Path(tmp), jem, 'normal'))
    blob, end, records = bytearray(), 0, []
    for a, (b, row) in sorted(rows.items()):
        check(a >= end, 'overlap')
        end = a+len(b)
        records.append(dict(row, offset=len(blob)))
        blob.extend(b)
    return dict(target=dict(path=h.TARGET, sha256=h.SHA), windows=len(rows), rows=records), bytes(blob)


def negative(t, jem, mode):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        objs = build(Path(tmp), jem, mode)
        name = entry(objs)
        records = []
        for a, k in [(MAP, 0), (ROW, 1), (SIG, 0), (LIMBS, 0), (WORD, None)]:
            o, i = get(objs, name)
            b = o.section(i)
            rels = list(h.bundle['relocations'](o, i))
            n = t.fdes[a]['range']
            expected = {('separate', LIMBS): 543, ('unretained', SIG): 288}.get((mode, a), n)
            check(len(b) == expected, 'control size')
            if n == expected:
                check(h.compare(b, t.body(a, n), rels)['relocation_qualified'], 'control isolation')
            else:
                records.append(dict(start=hex(a), body=b.hex(), fields=rels))
            if k is not None:
                name = rels[k]['symbol'].removeprefix('.text.')
        return records


def run(t, slots, jem):
    rec, blob = capture(t, slots, jem)
    for mode in ('separate', 'unretained'):
        rec[mode] = negative(t, jem, mode)
    return rec, blob


def report(t, rec, blob):
    rows = {int(r['start'], 16): r for r in rec['rows']}
    print('frames', h.frame['verify_records'](rec, t))
    for key in ('separate', 'unretained'):
        for m in rec[key]:
            print(key, m['start'], len(bytes.fromhex(m['body'])), t.fdes[int(m['start'], 16)]['range'])
    for a, r in rows.items():
        b = blob[r['offset']:r['offset']+r['size']]
        three['controls'](t, r, b)
        print(hex(a), len(b), r['raw_equal_bytes'], r['non_relocation_bytes'],
              len(r['relocations']), len(r['symbols']))
    for a, index, other in [(MAP, 0, 0x24e80f0), (ROW, 1, 0x5821020),
                            (SIG, 0, 0x5821540), (LIMBS, 3, 0x5821250)]:
        r = rows[a]
        b = blob[r['offset']:r['offset']+r['size']]
        fields = list(r['relocations'])
        check(other in t.fdes, 'alternate FDE')
        fields[index] = dict(fields[index], destination=hex(other))
        three['require_failure'](lambda: three['check_body'](a, b, t.body(a, len(b)), fields))
        print('rejected destination', hex(a), fields[index]['offset'], hex(other))
    for label, keys in [('readers', EXTRA), ('sort', proof.graph()), ('all', rows)]:
        print(label, len(keys), *(sum(rows[a][k] for a in keys)
              for k in ('size', 'raw_equal_bytes', 'non_relocation_bytes')),
              'fields', sum(len(rows[a]['relocations']) for a in keys),
              'hashes', len({rows[a]['sha256'] for a in keys}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/h.TARGET).read_bytes()
    check(sha(data) == h.SHA, 'target')
    print('Linux x86-64 node #115', h.SHA)
    t = h.frame['Target'](data)
    slots = {a: d for a, k, d in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')) if k == 8}
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        jem = wide.allocator(Path(tmp))
        rec, blob = run(t, slots, jem)
        check((rec, blob) == run(t, slots, jem), 'repeat')
    report(t, rec, blob)
    for name, b in [('bodies.bin', blob), ('records.json', (json.dumps(rec, indent=1, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(b)
        check((HERE/name).read_bytes() == b, 'drift')
        print(sha(b), name)


if __name__ == '__main__':
    main()
