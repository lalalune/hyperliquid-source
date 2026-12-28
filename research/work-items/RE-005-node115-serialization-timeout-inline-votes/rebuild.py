"""RE-005 node #115, timeout decoder and QC destruction."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
base = runpy.run_path(str(HERE.parent / 'RE-005-node115-serialization-grouped-records/rebuild.py'))
frame, compare, check, sha = (base[k] for k in ('frame', 'compare', 'check', 'sha'))
JEM = HERE.parent / 'RE-005-node115-serialization-codec-wave5/harness/jem_shim.rs'
QC = HERE.parent / 'RE-005-node115-serialization-qc-inline-votes'
VA, DEDUP, DROP = 0x2e3c6c0, 0x2319ad0, 0x2df8ec0
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EDGES = [
    (4, '2deyNt', 0x2cd7ac0),
    (4, 'RecordQc', 0x2e3c2e0),
    (2, '7timeout3row', 0x2935960),
    (4, '7timeout4vecs8read_vec', 0x232c8a0),
    (4, 'dedup_by', DEDUP),
    (4, 'BTreeMap', 0x23a49e0),
    (9, '_rjem_sdallocx', 0x64df4a0),
    (4, 'shrink_to', 0x24d9a40),
    (4, 'dying_next', 0x2448aa0),
    (4, 'insertion_sort_shift_left', 0x26ca5e0),
    (9, 'driftsort_main', 0x64e88e0),
    (9, '_rjem_sdallocx', 0x64df4a0),
    (4, 'drop_in_place', DROP),
    (4, '_Unwind_Resume', 0x63f0a50),
    (9, 'panic_in_cleanup', 0x64df4c0),
]
GOT = {0x64e88e0: 0x4f3ada0, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}
CALLERS = [(0x2b6aea0, 0x2b6b214), (0x2cdc130, 0x2cdc370)]


OUT = 0x5968f10
OUT_EDGES = [
    (4, '2deyNt', 0x5821250),
    (4, 'RecordQc', 0x5968d20),
    (2, '7timeout3row', 0x5820c70),
    (4, '7timeout4vecs8read_vec', 0x58258f0),
    (4, 'TimedVotes8from_vec', 0x4dbf950),
    (9, 'memcpy', 0x64df508),
    EDGES[6],
    (4, 'dying_next', 0x51dda90),
    (4, 'drop_in_place', 0x5953240),
    *EDGES[-2:],
]
NORMALIZE = [
    (4, 'dedup_by', 0x5b2e330),
    (4, 'BTreeMap', 0x5164930),
    (4, 'shrink_to', 0x5808d90),
    (4, 'insertion_sort_shift_left', 0x53ea3d0),
    EDGES[10], EDGES[6], EDGES[13],
]


def extract(funcs, *tokens):
    ((obj, idx, symbol),) = [f for f in funcs if all(tok in f[2] for tok in tokens)]
    rels = []
    for off, kind, add, ref in sorted(obj.rel.get(idx, [])):
        name, _, sec, _, _ = obj.syms[ref]
        if not name:
            name = next(n for n, k, s, _, _ in obj.syms if k == 2 and s == sec)
        rels.append(dict(offset=off, type=kind, width=4, addend=add, symbol=name))
    return obj.section(idx), symbol, rels, frame['extract_frame'](obj, idx)


def build(outline, negative=False):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        tmp = Path(tmp)
        def rustc(*args, edition=2021):
            subprocess.run(['rustc', '+1.95.0', f'--edition={edition}', *base['FLAGS'][1:], *args],
                           cwd=tmp, check=True)
        (tmp/'support.rs').write_text((QC/'support.rs').read_text(encoding="utf-8") + (HERE/'timed.rs').read_text(encoding="utf-8"), encoding="utf-8")
        for name, src in [('support', tmp/'support.rs'), ('bincode_fork', base['FORK']),
                          ('jem_shim', JEM)]:
            jem = name == 'jem_shim'
            extra = ['-Ccodegen-units=1'] if jem else []
            rustc('--crate-type=rlib', f'--crate-name={name}', '-Cembed-bitcode=yes', *extra,
                  '-o', f'lib{name}.rlib', src.name if name == 'support' else src, edition=2024 if jem else 2021)
        src = tmp/'node.rs'
        qc, sep, _ = (QC/'qc.rs').read_text(encoding="utf-8").partition('fn main()')
        check(sep, 'QC host')
        tc = (HERE/'timeout.rs').read_text(encoding="utf-8")
        cgu = 16
        if outline:
            qc = qc.replace('impl Decode for Votes {', 'impl Decode for Votes { #[inline(never)]')
            tc = tc.replace('impl TimedVotes {', 'impl TimedVotes { #[inline(never)]')
            if not negative:
                cgu = 10
        elif negative:
            tc = tc[:tc.index('    // Force')] + tc[tc.index('    std::hint::black_box(timeout::Timeout'):]
        src.write_text(qc + tc, encoding="utf-8")
        rustc('--crate-type=bin', '--emit=obj', f'-Ccodegen-units={cgu}', '-Crelocation-model=pie',
              '--extern', 'bincode_fork=libbincode_fork.rlib', '--extern', 'support=libsupport.rlib',
              '--extern', 'jem_shim=libjem_shim.rlib', '--crate-name=node', src.name)
        funcs = frame['collect_objs'](tmp)
        if negative:
            return len(extract(funcs, '7Timeout', '6Decode6decode')[0])
        return (extract(funcs, '7Timeout', '6Decode6decode'), extract(funcs, 'Timed', 'dedup_by'),
                extract(funcs, 'drop_in_place', '8RecordQc'), extract(funcs, 'RecordQc', '6Decode6decode'),
                extract(funcs, '_RNvMs_', 'TimedVotes8from_vec') if outline else None)


def validate(body, target, rels, va=VA, edges=EDGES):
    check(len(rels) == len(edges), 'edge count')
    for r, (kind, token, dest) in zip(rels, edges):
        i = r['offset']
        op = {2: b'\x48\x8d\x15', 4: b'\xe8', 9: b'\xff\x15'}[kind]
        if va in (DROP, 0x5953240) and kind == 9:
            op = b'\xff\x25'  # tail jump to sdallocx
        check((r['type'], r['width'], r['addend']) == (kind, 4, -4) and token in r['symbol'], token)
        check(body[i-len(op):i+4] == op + bytes(4), 'unlinked instruction')
        check(va + i + 4 + struct.unpack_from('<i', target, i)[0] == dest, 'destination')
    result = compare(body, target, rels)
    check(result['relocation_qualified'], 'opcode or other unmasked difference')
    return result


def report(t, builds):
    section = t.secs['.rela.dyn']
    dyn = {a: (typ, dest) for a, typ, dest in struct.iter_unpack(
        '<QQq', t.data[section['offset']:section['offset'] + section['size']]) if a in GOT or a == 0x64df508}
    for slot, destination in GOT.items():
        check(dyn[slot] == (8, destination), 'GOT resolution')
    check(dyn[0x64df508] == ((7 << 32) | 6, 0), 'GLOB_DAT')
    name = struct.unpack_from('<I', t.data, t.secs['.dynsym']['offset'] + 7 * 24)[0]
    check(t.data[t.secs['.dynstr']['offset'] + name:].startswith(b'memcpy\0'), 'memcpy')
    for _, token, a in EDGES + OUT_EDGES + NORMALIZE:
        if token == '_Unwind_Resume':
            plt = t.secs['.plt']
            check(plt['address'] <= a < plt['address'] + plt['size'], 'PLT')
        elif token != 'memcpy':
            check(GOT.get(a, a) in t.fdes, token)

    rows, blob = [], bytearray()

    def record(va, func, edges):
        body, sym, mask, unwind = func
        target = t.body(va, t.fdes[va]['range'])
        metrics = validate(body, target, mask, va, edges)
        check(t.table[va] == t.fdes[va]['fde'], 'header')
        matches = sorted(hex(k) for k, f in t.fdes.items() if f['range'] == len(body)
                         and compare(body, t.body(k, len(body)), mask)['relocation_qualified'])
        rows.append(dict(start=hex(va), size=len(body), fde=hex(t.table[va]), symbol=sym, **unwind,
                         source_sha256=sha(body), target_sha256=sha(target), matches=matches,
                         offset=len(blob), **metrics, relocations=[
                             dict(r, destination=hex(a)) for r, (_, _, a) in zip(mask, edges)]))
        blob.extend(body)

    for outline, (tc, dedup, drop, qc, norm) in enumerate(builds):
        va, edges, callers = (OUT, OUT_EDGES, [(0x59d5ea0, 0x59d60ec)]) if outline else (VA, EDGES, CALLERS)
        record(va, tc, edges)
        check(rows[-1]['matches'] == [hex(va)], 'ambiguous decoder')
        rows[-1].update(callers=[[hex(a), hex(b)] for a, b in callers], cgu=10 if outline else 16)
        for start, site in callers:
            check(base['calls'](t.body(start, t.fdes[start]['range']), start).get(site) == va, 'caller')
        rels = tc[2]
        check(rels[1]['symbol'] == qc[1] and rels[-3]['symbol'] == drop[1], 'QC bindings')
        if outline:
            check(rels[4]['symbol'] == norm[1] and norm[2][0]['symbol'] == dedup[1], 'normalizer binding')
            dest, calls, _ = base['CASES']['RecordQc']
            base['validate'](qc[0], t.body(dest, t.fdes[dest]['range']), dest, qc[2], calls)
            check(dedup[0] == builds[0][1][0] == t.body(0x5b2e330, t.fdes[0x5b2e330]['range']), 'twin')
            record(0x4dbf950, norm, NORMALIZE)
        else:
            check(rels[4]['symbol'] == dedup[1], 'dedup binding')
            runpy.run_path(str(QC/'rebuild.py'))['validate'](
                qc[0], t.body(0x2e3c2e0, t.fdes[0x2e3c2e0]['range']), qc[2])
            record(DEDUP, dedup, [])
        iterator = 7 if outline else 8
        check(drop[2][1]['symbol'] == rels[iterator]['symbol'], 'iterator binding')
        record(edges[-3][2], drop, [edges[6], edges[iterator]])
    rec = dict(target=dict(path=base['TARGET'], sha256=SHA), windows=len(rows), rows=rows,
               got={hex(a): hex(b) for a, b in GOT.items()} | {'0x64df508': 'memcpy'})
    rec['unwind'] = frame['verify_records'](rec, t)
    return rec, bytes(blob)


def register(rec, blob):
    from vaults_registry_i3925 import upsert_windows, load
    path = str(HERE.relative_to(ROOT))
    evidence, source = path + '/records.json', path + '/bodies.bin'
    entries = []
    occupied = load()['windows']
    for index, mode in [(0, 'inline'), (3, 'outlined')]:
        row = rec['rows'][index]
        va = int(row['start'], 16)
        key = f'node115-re005-tc-{mode}-votes-{va:x}'
        end = va + row['size']
        check(not any(w['target'] == 'node115' and w['id'] != key and w['start'] < end and
                      w['end'] > va for w in occupied), 'overlapping window')
        entries.append(dict(
            id=key, component='serialization', target='node115', start=va, end=end,
            label=f'bincode_fork timeout Decode with {mode} timed vote normalization ({va:#x})',
            source_kind='first-party clean-room rebuild',
            boundary_basis=f"Complete #115 FDE with matching CFA and LSDA, rustc 1.95.0 unlinked, {row['cgu']} CGUs",
            target_body_sha256=row['target_sha256'], evidence=evidence,
            source=dict(path=source, encoding='binary', offset=row['offset'], length=row['size'],
                        body_sha256=row['source_sha256']),
            relocations=dict(path=evidence, pointer=['rows', index, 'relocations'])))
    print(upsert_windows(entries, 'research/byte-windows/fp-serialization.json',
                         {source: sha(blob), evidence: sha((ROOT/evidence).read_bytes())}))


def main():
    parser = argparse.ArgumentParser()
    for flag in ('write', 'register', 'controls'):
        parser.add_argument('--' + flag, action='store_true')
    args = parser.parse_args()
    (ROOT/'work').mkdir(exist_ok=True)
    data = (ROOT/base['TARGET']).read_bytes()
    check(sha(data) == SHA, 'target digest')
    print('RE-005 #115', SHA)
    t = frame['Target'](data)
    builds = [build(False), build(True)]
    rec, blob = report(t, builds)
    for row in rec['rows']:
        print(row['start'], row['size'], 'raw', row['raw_equal_bytes'], 'non-reloc',
              row['equal_non_relocation_bytes'], 'candidates', len(row['matches']))
    print(rec['unwind'])
    if args.controls:
        rejected = 0
        for outline, (va, edges, expected) in enumerate([(VA, EDGES, 1058), (OUT, OUT_EDGES, 902)]):
            check(build(outline) == builds[outline], 'second build')
            neg = build(outline, True)
            print(hex(va), 'negative build', neg, 'bytes')
            check(neg == expected, 'negative control')
            body, _, rels, _ = builds[outline][0]
            for off in [0, len(body)-1] + [r['offset'] for r in rels]:
                bad = bytearray(t.body(va, len(body)))
                bad[off] ^= 1
                try:
                    validate(body, bad, rels, va, edges)
                except ValueError:
                    rejected += 1
                    continue
                raise ValueError('accepted corruption')
        print('unwind corruptions rejected', frame['run_controls'](rec, t))
        print('two builds identical per decoder,', rejected, 'corruptions rejected')
    if args.write:
        (HERE/'records.json').write_text(json.dumps(rec, indent=2) + '\n', encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(blob)
    check(rec == json.loads((HERE/'records.json').read_text(encoding="utf-8")) and
          blob == (HERE/'bodies.bin').read_bytes(), 'committed outputs differ')
    if args.register:
        register(rec, blob)


if __name__ == '__main__':
    main()
