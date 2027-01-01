"""RE-005 #3929. Follow the QC map's row pointer and signature calls in one build."""
import argparse
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
WI = Path.cwd()/'research/work-items'
PREFIX = 'RE-005-node115-serialization-'
WIDE = WI/(PREFIX+'wide-maps')
sys.path.insert(0, str(WIDE))
from wide import h, ROOT, CHAIN, allocator, check, three, sha, sources, graph, SLOTS, data_ref

MAP, VEC, ROW, SIG, WORDS = 0x4de6470, 0x5825e60, 0x5820e50, 0x542efe0, 0x5821540


def build(out, jem, plain=False):
    sources(out, 2)
    path = out/'support.rs'
    path.write_text("""
#[derive(Eq, Ord, PartialEq, PartialOrd)]
#[repr(transparent)]
pub struct Octet(pub u8);
#[derive(Eq, Ord, PartialEq, PartialOrd)]
pub struct Address(pub [u8; 20]);
""" + path.read_text().replace('[u8; 20]', 'Address'))
    path = out/'node.rs'
    src = path.read_text().replace('[u8; 20], Vote', 'Address, Vote')
    row = (HERE/'row.rs').read_text()
    if plain:
        row = row.replace('d.reader.take_fixed', 'd.reader.read')
    src = src[:src.index('#[inline(never)]\nfn row')]+row+src[src.index('pub mod vecs'):]
    src = src[:src.index('fn limbs<')]+src[src.index('pub mod maps'):]
    src = src.replace('fn main() {', '''fn main() {
    std::hint::black_box(read_sig::<SliceReader> as *const ());
    std::hint::black_box(bincode_fork::slow_paths());''')
    path.write_text(src)
    fork = out/'fork'
    shutil.copytree(WI/(PREFIX+'addr20-u64-decode')/'harness/bincode-fork/src', fork)
    lib = fork/'lib.rs'
    lib.write_text(lib.read_text()+(CHAIN/'roots.rs').read_text())
    de = fork/'de.rs'
    code = de.read_text().replace('impl Decode for u8 {\n    #[inline(never)]',
                                  'impl Decode for u8 {\n    #[inline(always)]')
    code = code.replace('pub trait Reader {', '''pub trait Reader {
    fn take_fixed(&mut self, dst: &mut [u8]) -> Result<(), DecodeError> { self.read(dst) }''')
    impl = "impl<'storage> Reader for SliceReader<'storage> {"
    code = code.replace(impl, impl+'\n'+(HERE/'read.rs').read_text())
    tuples = (WI/(PREFIX+'vote-triples')/'tuple.rs').read_text()
    tuples = tuples.replace('D: Decoder>(d: &mut D)', 'R: Reader>(d: &mut DecoderImpl<R, Configuration>)')
    tuples = tuples.replace('d.claim_container_read::<u64>(4)?', 'd.claim_bytes_read(32)?')
    de.write_text(code+tuples.replace('d.unclaim_bytes_read(8);', 'if d.config.limit().is_some() { d.bytes_read -= 8; }'))
    flags = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Coverflow-checks=yes',
             '-Csymbol-mangling-version=v0', '-Clto=thin']

    def run(*args):
        subprocess.run(flags+list(args), cwd=out, check=True)

    run('--crate-type=rlib', '--crate-name=bincode_fork', 'fork/lib.rs')
    run('--crate-type=rlib', '--crate-name=support', '-Ccodegen-units=16', 'support.rs')
    run('--crate-name=node', '-Ccodegen-units=16', '-Csave-temps', '--extern',
        'tikv_jemallocator='+str(jem), '-Ldependency='+str(jem.parent), '--extern',
        'bincode_fork=libbincode_fork.rlib', '--extern', 'support=libsupport.rlib', 'node.rs')
    return list(h.frame['collect_objs'](out))


def get(objs, name):
    (o, i, _), = [v for v in objs if v[2] == name]
    return o, i


def entry(objs):
    name, = [s for o, i, s in objs if '5Votes' in s and '6Decode6decode' in s and len(o.section(i)) == 453]
    return name


def trace(t, slots, objs):
    prior = json.loads((WIDE/'records.json').read_text())
    check(prior['target']['sha256'] == h.SHA, 'prior target')
    old = {int(r['start'], 16): r for r in prior['builds'][hex(MAP)]['rows']}
    check(set(old) == set(graph(2)), 'prior coverage')
    edges = graph(2) | {ROW: [SIG], SIG: [WORDS, WORDS]}
    todo = [(MAP, entry(objs))]
    out, misses, seen = {}, [], set()
    while todo:
        a, name = todo.pop()
        if (a, name) in seen:
            continue
        seen.add((a, name))
        o, i = get(objs, name)
        f = t.fdes[a]
        check(t.table[a] == f['fde'], 'FDE index')
        b = o.section(i)
        z = t.body(a, f['range'])
        rels = list(h.bundle['relocations'](o, i))
        if a not in edges:
            check(len(b) != len(z), 'expected different extent')
            misses.append(dict(start=hex(a), symbol=name, target_size=len(z), size=len(b),
                               body=b.hex(), fields=rels))
            continue
        check(len(b) == len(z), 'extent')
        pc = {p+k.size-4: k for p, k in h.decode(z).items()
              if 'rip' in k.op_str or k.mnemonic == 'call' and k.imm_size == 4}
        if a in old:
            check(sha(b) == old[a]['sha256'] and sha(z) == old[a]['target_sha256'], 'prior body')
        for n, (r, (_, _, _, ref), d) in enumerate(zip(rels, o.rel.get(i, []), edges[a], strict=True)):
            sym = r['symbol']
            ins = pc.pop(r['offset'])
            check(r['width'] == 4 and r['addend'] == -4, 'field')
            r.update(destination=hex(d), instruction=ins.bytes.hex())
            if a in old:
                previous = old[a]['relocations'][n]
                check(all(previous[k] == v for k, v in r.items() if k != 'symbol'), 'prior field')
            if r['type'] == 9:
                if d not in SLOTS:
                    check(a in old and sym == old[a]['relocations'][n]['symbol'] and sym in ('memcmp', 'memcpy', 'memmove'), 'import')
                    continue
                role, target = SLOTS[d]
                check(role in sym and slots[d] == target and target in t.fdes, 'slot')
                r['resolved'] = hex(target)
                if target not in edges and role != 'driftsort_main':
                    continue
                d = target
            elif r['type'] == 2:
                check(ins.mnemonic == 'lea', 'address')
                if a == VEC:
                    sec = o.syms[ref][2]
                    (off, kind, add, file), = o.rel[sec]
                    check((off, kind, add) == (0, 1, 0) and o.section(sec) == struct.pack('<QQII', 0, 7, 77, 17)
                          and three['symbol'](objs, o, file)[3][:7] == b'node.rs', 'refund location')
                    r['source_location'] = ['node.rs', 77, 17]
                    continue
                if d != ROW:
                    r['data'] = data_ref(t, slots, objs, o, i, ref, d, a, h.decode(z))
                    continue
            else:
                check(r['type'] == 4 and ins.bytes[0] == 0xe8, 'call')
                if d == 0x63f0a50:
                    check(sym == '_Unwind_Resume', 'resume')
                    continue
            todo.append((d, sym.removeprefix('.text.')))
        check(not pc, 'uncovered operand')
        row = dict(start=hex(a), size=len(b), fde=hex(f['fde']), relocations=rels, sha256=sha(b),
                   target_sha256=sha(z), **h.frame['extract_frame'](o, i), **three['check_body'](a, b, z, rels))
        if a in out:
            prev, r = out[a]
            check(prev == b and dict(row, symbols=r['symbols']) == r, 'shared')
            r['symbols'].append(name)
        else:
            out[a] = b, dict(row, symbols=[name])
    check(set(out) == set(edges) and len(out) == 17, 'graph')
    check(sorted((int(x['start'], 16), x['size']) for x in misses) ==
          [(0x4f39140, 221), (0x4f3ab90, 221), (WORDS, 338)], 'open functions')
    return out, misses


def capture(t, slots, jem):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out, misses = trace(t, slots, build(Path(tmp), jem))
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        plain = build(Path(tmp), jem, True)
    o, i = get(plain, entry(plain))
    check(o.section(i) == out[MAP][0], 'plain map')
    name = list(h.bundle['relocations'](o, i))[0]['symbol'].removeprefix('.text.')
    o, i = get(plain, name)
    b = o.section(i)
    fields = list(h.bundle['relocations'](o, i))
    check(name in out[ROW][1]['symbols'] and len(b) == 463 and len(fields) == 1
          and fields[0]['offset'] == 173 and fields[0]['symbol'].removeprefix('.text.') in out[SIG][1]['symbols'],
          'plain row')
    control = h.compare(b, t.body(ROW, len(b)), fields)
    diff = control['non_relocation_difference_offsets']
    check(len(diff) == 50 and (diff[0], diff[-1]) == (108, 160), 'plain differences')
    blob, rows, end = bytearray(), [], 0
    for a, (body, row) in sorted(out.items()):
        check(a >= end, 'overlap')
        end = a+len(body)
        rows.append(dict(row, offset=len(blob)))
        blob.extend(body)
    return dict(target=dict(path=h.TARGET, sha256=h.SHA), windows=len(rows), rows=rows, misses=misses,
                plain_row=dict(body=b.hex(), fields=fields, **control)), bytes(blob)


def report(t, rec, blob):
    exact = [r for r in rec['rows'] if int(r['start'], 16) != VEC]
    print('frames', h.frame['verify_records'](dict(rec, windows=len(exact), rows=exact), t))
    for row in rec['rows']:
        a, n, p = int(row['start'], 16), row['size'], row['offset']
        body = blob[p:p+n]
        if a == VEC:
            tr = h.frame['target_record'](t, a)
            check(row['lsda'] == 'ffff011600ec020000ec026d850500e6040d830500f3043c0000'
                  and tr['lsda'].hex() == 'ffff0111ec026d850500e6040d830500f3043c0000'
                  and tr['program'] == h.frame['linked_program'](row), 'known vector mismatch')
            three['require_failure'](lambda: h.frame['verify_records'](dict(rec, windows=1, rows=[row]), t))
            print('LSDA mismatch', row['lsda'], tr['lsda'].hex())
            edited = bytearray(t.body(a, n))
            for pos in range(n):
                edited[pos] ^= 1
                three['require_failure'](lambda: three['check_body'](a, body, edited, row['relocations']))
                edited[pos] ^= 1
            three['require_failure'](lambda: three['check_body'](a, body[:-1], edited, row['relocations']))
        else:
            three['controls'](t, row, body)
        print(hex(a), n, row['raw_equal_bytes'], row['non_relocation_bytes'], len(row['relocations']))
    for r in rec['misses']:
        print('extent mismatch', r['start'], r['size'], r['target_size'])
    print('plain read row fixed differences', len(rec['plain_row']['non_relocation_difference_offsets']))
    print('total', *(sum(r[k] for r in rec['rows']) for k in ('size', 'raw_equal_bytes', 'non_relocation_bytes')))
    print('fields', sum(len(r['relocations']) for r in rec['rows']))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/h.TARGET).read_bytes()
    check(sha(data) == h.SHA, 'digest')
    print('Linux x86-64 node #115', h.SHA)
    t = h.frame['Target'](data)
    slots = {a: d for a, k, d in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')) if k == 8}
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        jem = allocator(Path(tmp))
        rec, blob = capture(t, slots, jem)
        check((rec, blob) == capture(t, slots, jem), 'repeat')
    report(t, rec, blob)
    for name, b in [('bodies.bin', blob), ('records.json', (json.dumps(rec, indent=1, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE/name).write_bytes(b)
        check((HERE/name).read_bytes() == b, 'drift')
        print(sha(b), name)


if __name__ == '__main__':
    main()
