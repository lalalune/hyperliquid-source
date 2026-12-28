"""RE-005 #115 paired map decoder. No execution of target or comparison objects."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
qc = runpy.run_path(str(HERE.parent / 'RE-005-node115-serialization-qc-outlined-votes/rebuild.py'))
tc, base, frame = (qc[k] for k in ('tc', 'base', 'frame'))
compare, check, sha, extract = (qc[k] for k in ('compare', 'check', 'sha', 'extract'))
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PAIR, LEFT, RIGHT, DROP = 0x5ad0aa0, 0x4dc0330, 0x4de6040, 0x5b29190
FREE = (9, '_rjem_sdallocx', 0x64df4a0)
RESUME = (4, '_Unwind_Resume', 0x63f0a50)
NEXT = (4, 'dying_next', 0x51dda90)
GOT = {0x64e8640: 0x4f3b0f0, 0x64e8668: 0x4f3b530, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}


def normalization(tree, sort):
    return [(4, 'dedup_by', 0x5b2d7c0), (4, 'BTreeMap', tree), (4, 'shrink_to', 0x5801ca0),
            (4, 'insertion_sort_shift_left', 0x53e6aa0), (9, 'driftsort_main', sort), FREE, RESUME]


EDGES = {
    PAIR: [(4, 'decode_u8_arrayKj20_', 0x5821430), (2, '4left3row', 0x542bfd0),
           (4, '8read_vec', 0x5825bb0), (4, '10Signatures8from_vec', LEFT),
           (4, '6Proofs', RIGHT), FREE, NEXT, (4, 'drop_in_place', DROP),
           RESUME, (9, 'panic_in_cleanup', 0x64df4c0)],
    LEFT: normalization(0x5166d60, 0x64e8640),
    RIGHT: [(2, '3rowNt', 0x542bfd0), (4, '8read_vec', 0x5826110)] + normalization(0x51599d0, 0x64e8668),
    DROP: [FREE, NEXT],
}


def build(single=False):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as directory:
        tmp = Path(directory)

        def rustc(*args, edition=2021):
            subprocess.run(['rustc', '+1.95.0', f'--edition={edition}', *base['FLAGS'][1:], *args],
                           cwd=tmp, check=True)

        for name, src in [('support', HERE/'support.rs'), ('bincode_fork', base['FORK']),
                          ('jem_shim', tc['JEM'])]:
            jem = name == 'jem_shim'
            extra = ['-Ccodegen-units=1'] if jem else []
            rustc('--crate-type=rlib', f'--crate-name={name}', '-Cembed-bitcode=yes', *extra,
                  '-o', f'lib{name}.rlib', src, edition=2024 if jem else 2021)
        cfg = ['--cfg', 'single_consumer'] if single else []
        rustc('--crate-type=bin', '--emit=obj', '-Ccodegen-units=16', '-Crelocation-model=pie',
              '--extern', 'bincode_fork=libbincode_fork.rlib', '--extern', 'support=libsupport.rlib',
              '--extern', 'jem_shim=libjem_shim.rlib', '--crate-name=node', *cfg, HERE/'pair.rs')
        funcs = frame['collect_objs'](tmp)
        parent = extract(funcs, '4Pair', '6Decode6decode')
        if single:
            return len(parent[0])
        return {PAIR: parent, LEFT: extract(funcs, '_RNvMs_', '10Signatures8from_vec'),
                RIGHT: extract(funcs, '6Proofs', '6Decode6decode'),
                DROP: extract(funcs, 'drop_in_place', '10Signatures'),
                'left': extract(funcs, 'dedup_by', '9Signature'),
                'right': extract(funcs, 'dedup_by', '5Proof')}


def validate(va, body, target, rels):
    for r, (kind, token, dest) in zip(rels, EDGES[va], strict=True):
        i = r['offset']
        op = {2: b'\x48\x8d\x15', 4: b'\xe8', 9: b'\xff\x15'}[kind]
        if va == DROP and kind == 9:
            op = b'\xff\x25'
        check((r['type'], r['width'], r['addend']) == (kind, 4, -4) and token in r['symbol'], token)
        check(body[i-len(op):i+4] == op + bytes(4), 'unlinked instruction')
        check(va + i + 4 + struct.unpack_from('<i', target, i)[0] == dest, 'destination')
    metrics = compare(body, target, rels)
    check(metrics['relocation_qualified'], 'unmasked mismatch')
    return metrics


def report(t, built):
    qc['slots'](t)  # includes _Unwind_Resume JUMP_SLOT and symbol
    s = t.secs['.rela.dyn']
    slots = {a: v for a, k, v in struct.iter_unpack('<QQq', t.data[s['offset']:s['offset']+s['size']])
             if k == 8 and a in GOT}
    check(slots == GOT, 'relative slots')
    caller = 0x582b520
    check(base['calls'](t.body(caller, t.fdes[caller]['range']), caller)[0x582b5e6] == PAIR, 'xref')
    parent = built[PAIR][2]
    for i, dest in [(3, LEFT), (4, RIGHT), (7, DROP)]:
        check(parent[i]['symbol'] == built[dest][1], 'parent linkage')
    check(parent[6]['symbol'] == built[DROP][2][1]['symbol'], 'iterator linkage')
    for va, key, token in [(LEFT, 'left', '9Signature'), (RIGHT, 'right', '5Proof')]:
        normal = built[va][2][-7:]
        check(all(token in r['symbol'] for r in normal[:5]), 'type linkage')
        check(normal[0]['symbol'] == built[key][1], 'dedup linkage')
        check(not built[key][2] and built[key][0] == t.body(0x5b2d7c0, t.fdes[0x5b2d7c0]['range']), 'dedup')
    rows, blob = [], bytearray()
    for va, edges in EDGES.items():
        body, sym, rels, unwind = built[va]
        target = t.body(va, t.fdes[va]['range'])
        check(len(body) == len(target) and t.table[va] == t.fdes[va]['fde'], 'extent')
        metrics = validate(va, body, target, rels)
        for _, token, dest in edges:
            check(token == '_Unwind_Resume' or GOT.get(dest, dest) in t.fdes, 'callee')
        matches = sorted(hex(a) for a, f in t.fdes.items() if f['range'] == len(body) and
                         compare(body, t.body(a, len(body)), rels)['relocation_qualified'])
        rows.append(dict(start=hex(va), size=len(body), fde=hex(t.table[va]), symbol=sym, **unwind,
                         source_sha256=sha(body), target_sha256=sha(target), matches=matches,
                         offset=len(blob), **metrics, relocations=[
                             dict(r, destination=hex(a)) for r, (_, _, a) in zip(rels, edges)]))
        blob.extend(body)
    check(rows[0]['matches'] == [hex(PAIR)], 'ambiguous parent')
    rec = dict(target=dict(path=base['TARGET'], sha256=SHA), windows=len(rows), rows=rows,
               caller=['0x582b520', '0x582b5e6'], got={hex(a): hex(b) for a, b in GOT.items()})
    rec['unwind'] = frame['verify_records'](rec, t)
    return rec, bytes(blob)


def register(rec, blob):
    from vaults_registry_i3925 import upsert_windows, load
    path = str(HERE.relative_to(ROOT))
    evidence, source = path + '/records.json', path + '/bodies.bin'
    entries = []
    occupied = load()['windows']
    for index, label in enumerate(('hash and paired maps Decode', 'left map from rows', 'right map Decode')):
        row = rec['rows'][index]
        va = int(row['start'], 16)
        if va == 0x4dc0330:
            prior, = [w for w in occupied if w['id'] == 'node115-abci-replay-map-4dc0330']
            check(prior['start'] == va and prior['end'] == va + row['size'] and
                  prior['target_body_sha256'] == row['target_sha256'] and
                  prior['source']['body_sha256'] == row['source_sha256'], 'shared constructor')
            continue
        key = f'node115-re005-paired-maps-{va:x}'
        end = va + row['size']
        check(not any(w['target'] == 'node115' and w['id'] != key and w['start'] < end and
                      w['end'] > va for w in occupied), 'overlapping window')
        entries.append(dict(
            id=key, component='serialization', target='node115', start=va, end=end,
            label=f'bincode_fork {label} ({va:#x})',
            source_kind='first-party clean-room rebuild',
            boundary_basis='Complete #115 FDE with matching CFA and LSDA, rustc 1.95.0 unlinked',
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
    built = build()
    rec, blob = report(t, built)
    for row in rec['rows']:
        print(row['start'], row['size'], 'raw', row['raw_equal_bytes'], 'non-reloc',
              row['equal_non_relocation_bytes'], 'candidates', len(row['matches']))
    print(rec['unwind'])
    if args.controls:
        check(build() == built, 'second build')
        size = build(single=True)
        check(size == 631, 'single consumer control')
        print('single iterator consumer', size)
        rejected = 0
        for va in EDGES:
            body, _, rels, _ = built[va]
            for off in [0, len(body)-1] + [r['offset'] for r in rels]:
                bad = bytearray(t.body(va, len(body)))
                bad[off] ^= 1
                try:
                    validate(va, body, bad, rels)
                except ValueError:
                    rejected += 1
                    continue
                raise ValueError('accepted corruption')
        print('unwind corruptions rejected', frame['run_controls'](rec, t))
        print('two builds identical,', rejected, 'corruptions rejected')
    if args.write:
        (HERE/'records.json').write_text(json.dumps(rec, indent=2) + '\n', encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(blob)
    check(rec == json.loads((HERE/'records.json').read_text(encoding="utf-8")) and
          blob == (HERE/'bodies.bin').read_bytes(), 'committed outputs differ')
    if args.register:
        register(rec, blob)


if __name__ == '__main__':
    main()
