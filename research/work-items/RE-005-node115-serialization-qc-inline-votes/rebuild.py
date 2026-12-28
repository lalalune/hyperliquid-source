"""RE-005 node #115, grouped QC with inline vote collection."""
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
VA, DEDUP = 0x2e3c2e0, 0x2318520
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EDGES = [(4, '2deyNt', 0x2cd7ac0)] * 5 + [
    (4, 'decode_u8_arrayKj20_', 0x2cd7ca0),
    (2, '3rowNt', 0x29357b0),
    (4, 'read_vec', 0x232d270),
    (4, 'dedup_by', DEDUP),
    (4, 'BTreeMap', 0x239fc90),
    (4, 'shrink_to', 0x24d0960),
    (4, 'insertion_sort_shift_left', 0x26c75f0),
    (9, 'driftsort_main', 0x64e88d8),
    (9, '_rjem_sdallocx', 0x64df4a0),
    (4, '_Unwind_Resume', 0x63f0a50),
]
GOT = {0x64e88d8: 0x4f39140, 0x64df4a0: 0x635de30}
CALLERS = [(0x232b370, 0x232b3e6), (0x2831880, 0x2831a61), (0x2cdc130, 0x2cdc26a),
           (0x2e3c6c0, 0x2e3c700), (0x2e41ae0, 0x2e41b9f)]


def build(negative=False):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        tmp = Path(tmp)
        def rustc(*args, edition=2021):
            subprocess.run(['rustc', '+1.95.0', f'--edition={edition}', *base['FLAGS'][1:], *args],
                           cwd=tmp, check=True)
        for name, src in [('support', HERE/'support.rs'), ('bincode_fork', base['FORK']),
                          ('jem_shim', JEM)]:
            jem = name == 'jem_shim'
            extra = ['-Ccodegen-units=1'] if jem else []
            rustc('--crate-type=rlib', f'--crate-name={name}', '-Cembed-bitcode=yes', *extra,
                  '-o', f'lib{name}.rlib', src, edition=2024 if jem else 2021)
        src = HERE/'qc.rs'
        if negative:
            local = src.read_text(encoding="utf-8").replace('sort_by(support::cmp_key)', 'sort_by(|a, b| a.0.cmp(&b.0))')
            check(local != src.read_text(encoding="utf-8"), 'missing comparator')
            src = tmp/'qc.rs'
            src.write_text(local, encoding="utf-8")
        rustc('--crate-type=bin', '--emit=obj', '-Ccodegen-units=16', '-Crelocation-model=pie',
              '--extern', 'bincode_fork=libbincode_fork.rlib', '--extern', 'support=libsupport.rlib',
              '--extern', 'jem_shim=libjem_shim.rlib', '--crate-name=node', src)
        funcs = frame['collect_objs'](tmp)
        ((obj, idx, symbol),) = [f for f in funcs if 'RecordQc' in f[2] and '6Decode6decode' in f[2]]
        rels = []
        for off, kind, add, ref in sorted(obj.rel[idx]):
            name, _, sec, _, _ = obj.syms[ref]
            if not name:
                name = next(n for n, k, s, _, _ in obj.syms if k == 2 and s == sec)
            rels.append(dict(offset=off, type=kind, width=4, addend=add, symbol=name))
        ((helper, hidx, hsym),) = [f for f in funcs if 'dedup_by' in f[2]]
        check(not helper.rel.get(hidx), 'unexpected dedup relocation')
        return (obj.section(idx), symbol, rels, frame['extract_frame'](obj, idx),
                helper.section(hidx), hsym, frame['extract_frame'](helper, hidx))


def validate(body, target, rels):
    check(len(rels) == len(EDGES), 'edge count')
    for r, (kind, token, dest) in zip(rels, EDGES):
        i = r['offset']
        op = {2: b'\x48\x8d\x15', 4: b'\xe8', 9: b'\xff\x15'}[kind]
        check((r['type'], r['width'], r['addend']) == (kind, 4, -4) and token in r['symbol'], token)
        check(body[i-len(op):i+4] == op + bytes(4), 'unlinked instruction')
        check(VA + i + 4 + struct.unpack_from('<i', target, i)[0] == dest, 'destination')
    result = compare(body, target, rels)
    check(result['relocation_qualified'], 'opcode or other unmasked difference')
    return result


def report(t, built):
    body, name, rels, fr, helper, hsym, hf = built
    target = t.body(VA, t.fdes[VA]['range'])
    metrics = validate(body, target, rels)
    check(helper == t.body(DEDUP, t.fdes[DEDUP]['range']), 'dedup helper')
    check(rels[8]['symbol'] == hsym, 'dedup binding')
    for start, site in CALLERS:
        check(base['calls'](t.body(start, t.fdes[start]['range']), start).get(site) == VA, 'caller')
    section = t.secs['.rela.dyn']
    actual = {a: dest for a, typ, dest in struct.iter_unpack(
        '<QQq', t.data[section['offset']:section['offset'] + section['size']]) if typ == 8 and a in GOT}
    check(actual == GOT, 'GOT resolution')
    for _, token, a in EDGES:
        if token == '_Unwind_Resume':
            plt = t.secs['.plt']
            check(plt['address'] <= a < plt['address'] + plt['size'], 'PLT')
        else:
            check(GOT.get(a, a) in t.fdes, token)
    rows = []
    for a, b, unwind, sym, mask in [(VA, body, fr, name, rels), (DEDUP, helper, hf, hsym, [])]:
        check(t.table[a] == t.fdes[a]['fde'], 'header')
        matches = sorted(hex(k) for k, f in t.fdes.items() if f['range'] == len(b)
                         and compare(b, t.body(k, len(b)), mask)['relocation_qualified'])
        rows.append(dict(start=hex(a), size=len(b), fde=hex(t.table[a]), symbol=sym, **unwind,
                         source_sha256=sha(b), target_sha256=sha(t.body(a, len(b))), matches=matches))
    check(rows[0]['matches'] == [hex(VA)], 'ambiguous caller')
    rows[0].update(metrics, callers=[[hex(a), hex(b)] for a, b in CALLERS],
                   relocations=[dict(r, destination=hex(a)) for r, (_, _, a) in zip(rels, EDGES)],
                   got={hex(a): hex(b) for a, b in actual.items()})
    rec = dict(target=dict(path=base['TARGET'], sha256=SHA), windows=2, rows=rows)
    rec['unwind'] = frame['verify_records'](rec, t)
    return rec, body + helper


def register(rec, blob):
    from vaults_registry_i3925 import upsert_windows, load
    path = str(HERE.relative_to(ROOT))
    evidence, source = path + '/records.json', path + '/bodies.bin'
    row = rec['rows'][0]
    key = 'node115-re005-qc-inline-votes-2e3c2e0'
    end = VA + row['size']
    check(not any(w['target'] == 'node115' and w['id'] != key and w['start'] < end and
                  w['end'] > VA for w in load()['windows']), 'overlapping window')
    entry = dict(id=key, component='serialization', target='node115', start=VA, end=end,
                 label='bincode_fork QC Decode with inline vote map normalization (0x2e3c2e0)',
                 source_kind='first-party clean-room rebuild',
                 boundary_basis='Complete #115 .eh_frame FDE with matching CFA and LSDA, rustc 1.95.0 unlinked',
                 target_body_sha256=row['target_sha256'], evidence=evidence,
                 source=dict(path=source, encoding='binary', offset=0, length=row['size'],
                             body_sha256=row['source_sha256']),
                 relocations=dict(path=evidence, pointer=['rows', 0, 'relocations']))
    print(upsert_windows([entry], 'research/byte-windows/fp-serialization.json',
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
    row, h = rec['rows']
    print('0x2e3c2e0', row['size'], 'raw', row['raw_equal_bytes'], 'non-reloc', row['equal_non_relocation_bytes'])
    print('0x2318520 raw', h['size'], 'matches', h['matches'])
    print(rec['unwind'])
    if args.controls:
        check(build() == built, 'second build')
        neg = build(True)
        print('local comparator', len(neg[0]), 'bytes, drift relocation type', neg[2][-3]['type'])
        check(len(neg[0]) != len(built[0]) and neg[2][-3]['type'] == 4, 'comparator control')
        for off in [0, len(built[0])-1] + [r['offset'] for r in built[2]]:
            bad = bytearray(t.body(VA, len(built[0])))
            bad[off] ^= 1
            try:
                validate(built[0], bad, built[2])
            except ValueError:
                continue
            raise ValueError('accepted corruption')
        print('two builds identical, 17 corruptions rejected')
    if args.write:
        (HERE/'records.json').write_text(json.dumps(rec, indent=2) + '\n', encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(blob)
    check(rec == json.loads((HERE/'records.json').read_text(encoding="utf-8")) and
          blob == (HERE/'bodies.bin').read_bytes(), 'committed outputs differ')
    if args.register:
        register(rec, blob)


if __name__ == '__main__':
    main()
