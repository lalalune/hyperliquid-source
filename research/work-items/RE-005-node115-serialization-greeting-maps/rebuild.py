"""Offline RE-005 #115 two-map greeting and map/set decoders."""
import argparse
import json
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / 'RE-005-node115-serialization-paired-maps'
prior = runpy.run_path(str(PREV / 'rebuild.py'))
qc, tc, base, frame = (prior[k] for k in ('qc', 'tc', 'base', 'frame'))
compare, check, sha, extract = (prior[k] for k in ('compare', 'check', 'sha', 'extract'))
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PAIR, LEFT, RIGHT = 0x27392f0, 0x2dafd30, 0x2dd25f0
GROUP, WEIGHTS = 0x2707930, 0x2dd27c0
DROP, DROP_W = 0x2784410, 0x2777090
FREE, RESUME = prior['FREE'], prior['RESUME']
CLEAN = (9, 'panic_in_cleanup', 0x64df4c0)
TREE = (4, '4Drop4drop', 0x2478910)
TREE_W = (4, '4Drop4drop', 0x2474d20)
GOT = {**prior['GOT'], 0x64e8670: 0x4f383e0}
CALLERS = {0x2ce1dc0: (0x2ce1f2a, PAIR), 0x2cf04a0: (0x2cf0540, GROUP)}
LABELS = {PAIR: 'hash and paired signature maps Decode, first CGU',
          LEFT: 'first signature map from rows, first CGU',
          RIGHT: 'second signature map Decode, first CGU',
          GROUP: 'address-u64 map and address set Decode',
          WEIGHTS: 'address-u64 map Decode'}


def normalization(tree, sort, wide=True):
    return [(4, 'dedup_by', 0x2318520 if wide else 0x2318720), (4, 'BTreeMap', tree),
            (4, 'shrink_to', 0x24d0960 if wide else 0x24ce380),
            (4, 'insertion_sort_shift_left', 0x26c75f0 if wide else 0x26c6ef0),
            (9, 'driftsort_main', sort), FREE, RESUME]


EDGES = {
    PAIR: [(4, 'decode_u8_arrayKj20_', 0x2cd7ca0), (2, '4left3row', 0x24e80f0),
           (4, '8read_vec', 0x232c5f0), (4, '10Signatures8from_vec', LEFT),
           (4, '6Proofs', RIGHT), TREE, FREE, (4, 'drop_in_place', DROP), RESUME, CLEAN],
    LEFT: normalization(0x23abf60, 0x64e8640),
    RIGHT: [(2, '4pair3row', 0x2455370), (4, '8read_vec', 0x232be90)] + normalization(0x23b6cc0, 0x64e8668),
    GROUP: [(4, '7Weights', WEIGHTS), (4, '7members', 0x232b4e0), TREE_W, FREE,
            (4, 'drop_in_place', DROP_W), RESUME, CLEAN],
    WEIGHTS: [(2, '5entry', 0x29356c0), (4, '8read_vec', 0x232d520)] + normalization(0x239f350, 0x64e8670, False),
    DROP: [TREE, FREE],
    DROP_W: [TREE_W, FREE],
}


def build(default=False):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as directory:
        tmp = Path(directory)
        for src, dest in [(PREV/'pair.rs', 'pair.rs'), (PREV/'support.rs', 'signatures.rs'),
                          (HERE/'support.rs', 'support.rs'), (HERE/'maps.rs', 'maps.rs')]:
            shutil.copyfile(src, tmp/dest)

        def rustc(*args, edition=2021):
            subprocess.run(['rustc', '+1.95.0', f'--edition={edition}', *base['FLAGS'][1:], *args],
                           cwd=tmp, check=True)

        for name, src in [('support', tmp/'support.rs'), ('bincode_fork', base['FORK']),
                          ('jem_shim', tc['JEM'])]:
            jem = name == 'jem_shim'
            extra = ['-Ccodegen-units=1'] if jem else []
            rustc('--crate-type=rlib', f'--crate-name={name}', '-Cembed-bitcode=yes', *extra,
                  '-o', f'lib{name}.rlib', src, edition=2024 if jem else 2021)
        cfg = [] if default else ['-Cllvm-args=-import-instr-limit=70']
        rustc('--crate-type=bin', '--emit=obj', '-Ccodegen-units=12', '-Crelocation-model=pie',
              '--extern', 'bincode_fork=libbincode_fork.rlib', '--extern', 'support=libsupport.rlib',
              '--extern', 'jem_shim=libjem_shim.rlib', '--crate-name=node', *cfg, tmp/'maps.rs')
        funcs = frame['collect_objs'](tmp)
        parent = extract(funcs, '4Pair', '6Decode6decode')
        group = extract(funcs, '5Group', '6Decode6decode')
        if default:
            return len(parent[0]), len(group[0])
        return {PAIR: parent, GROUP: group, WEIGHTS: extract(funcs, '7Weights', '6Decode6decode'),
                DROP_W: extract(funcs, 'drop_in_place', '7Weights'),
                'weights': extract(funcs, 'dedup_by', '7Weights'),
                LEFT: extract(funcs, '_RNvMs_', '10Signatures8from_vec'),
                RIGHT: extract(funcs, '6Proofs', '6Decode6decode'),
                DROP: extract(funcs, 'drop_in_place', '10Signatures'),
                'left': extract(funcs, 'dedup_by', '9Signature'),
                'right': extract(funcs, 'dedup_by', '5Proof')}


def validate(va, body, target, rels):
    for r, (kind, token, dest) in zip(rels, EDGES[va], strict=True):
        i = r['offset']
        op = {2: b'\x48\x8d\x15', 4: b'\xe8', 9: b'\xff\x15'}[kind]
        if va in (DROP, DROP_W):
            op = b'\xff\x25' if kind == 9 else b'\xe9'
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
    for caller, (site, callee) in CALLERS.items():
        check(base['calls'](t.body(caller, t.fdes[caller]['range']), caller)[site] == callee, 'xref')
    for row, first, second, value in [(0x2455370, 0x2455387, 0x24553cf, 0x2cd7830),
                                      (0x24e80f0, 0x24e8107, 0x24e814f, 0x2cd7830),
                                      (0x29356c0, 0x29356d3, 0x293570a, 0x2cd7ac0)]:
        calls = base['calls'](t.body(row, t.fdes[row]['range']), row)
        check(calls[first] == 0x2cd7d20 and calls[second] == value, 'address and value readers')
    for parent, slot, child in [(PAIR, 3, LEFT), (PAIR, 4, RIGHT), (PAIR, 7, DROP),
                                (GROUP, 0, WEIGHTS), (GROUP, 4, DROP_W)]:
        check(built[parent][2][slot]['symbol'] == built[child][1], 'parent linkage')
    for parent, slot, drop in [(PAIR, 5, DROP), (GROUP, 2, DROP_W)]:
        check(built[parent][2][slot]['symbol'] == built[drop][2][0]['symbol'], 'tree cleanup')
    for va, key, token in [(LEFT, 'left', '9Signature'), (RIGHT, 'right', '5Proof'),
                           (WEIGHTS, 'weights', 'Ahj14_y')]:
        normal = built[va][2][-7:]
        check(all(token in r['symbol'] for r in normal[:5]), 'type linkage')
        check(normal[0]['symbol'] == built[key][1], 'dedup linkage')
        dest = EDGES[va][-7][2]
        check(not built[key][2] and built[key][0] == t.body(dest, t.fdes[dest]['range']), 'dedup')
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
    for index in (0, 3, 4):
        check(rows[index]['matches'] == [rows[index]['start']], 'ambiguous parent or map')
    # Reject an instruction-only twin even if its displacement mask qualifies.
    for index in (1, 2):
        va = int(rows[index]['start'], 16)
        body, _, rels, _ = built[va]
        resolved = []
        for match in rows[index]['matches']:
            a = int(match, 16)
            target = t.body(a, len(body))
            if all(a + r['offset'] + 4 + struct.unpack_from('<i', target, r['offset'])[0] == dest
                   for r, (_, _, dest) in zip(rels, EDGES[va], strict=True)):
                resolved.append(a)
        check(resolved == [va], 'ambiguous constructor after resolving edges')
    rec = dict(target=dict(path=base['TARGET'], sha256=SHA), windows=len(rows), rows=rows,
               callers=[[hex(a), hex(i), hex(b)] for a, (i, b) in CALLERS.items()], got={hex(a): hex(b) for a, b in GOT.items()})
    rec['unwind'] = frame['verify_records'](rec, t)
    return rec, bytes(blob)


def register(rec, blob):
    from vaults_registry_i3925 import upsert_windows, load
    path = str(HERE.relative_to(ROOT))
    evidence, source = path + '/records.json', path + '/bodies.bin'
    entries = []
    occupied = load()['windows']
    for index, label in enumerate(LABELS.values()):
        row = rec['rows'][index]
        va = int(row['start'], 16)
        if va == LEFT:  # node115-xcopy-2dafd30 already covers the first map.
            continue
        key = f'node115-re005-greeting-maps-{va:x}'
        end = va + row['size']
        check(not any(w['target'] == 'node115' and w['id'] != key and w['start'] < end and
                      w['end'] > va for w in occupied), 'overlapping window')
        entries.append(dict(
            id=key, component='serialization', target='node115', start=va, end=end,
            toolchain_condition='Probe uses -Cllvm-args=-import-instr-limit=70, not a recovered node flag',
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
        size = build(default=True)
        check(size == (631, 351), f'default control {size}')
        print('default import limit', size)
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
