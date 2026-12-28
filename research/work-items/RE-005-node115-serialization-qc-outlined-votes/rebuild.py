"""RE-005, unlinked outlined QC vote reader and its caller and dedup bindings."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
tc = runpy.run_path(str(HERE.parent / 'RE-005-node115-serialization-timeout-inline-votes/rebuild.py'))
base, qc, extract = tc['base'], tc['QC'], tc['extract']
frame, compare, check, sha = (base[k] for k in ('frame', 'compare', 'check', 'sha'))
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA, DEDUP = 0x4de6470, 0x5b2d7c0
EDGES = [
    (2, '3rowNt', 0x5820e50),
    (4, 'read_vec', 0x5825e60),
    (4, 'dedup_by', DEDUP),
    (4, 'BTreeMap', 0x515d480),
    (4, 'shrink_to', 0x5801ca0),
    (4, 'insertion_sort_shift_left', 0x53e6aa0),
    (9, 'driftsort_main', 0x64e88d8),
    (9, '_rjem_sdallocx', 0x64df4a0),
    (4, '_Unwind_Resume', 0x63f0a50),
]
GOT = {0x64e88d8: 0x4f39140, 0x64df4a0: 0x635de30}


def build(private=False):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        tmp = Path(tmp)

        def rustc(*args, edition=2021):
            subprocess.run(['rustc', '+1.95.0', f'--edition={edition}', *base['FLAGS'][1:], *args],
                           cwd=tmp, check=True)

        for name, src in [('support', qc/'support.rs'), ('bincode_fork', base['FORK']),
                          ('jem_shim', tc['JEM'])]:
            jem = name == 'jem_shim'
            extra = ['-Ccodegen-units=1'] if jem else []
            rustc('--crate-type=rlib', f'--crate-name={name}', '-Cembed-bitcode=yes', *extra,
                  '-o', f'lib{name}.rlib', src, edition=2024 if jem else 2021)
        unit, sep, _ = (qc/'qc.rs').read_text(encoding="utf-8").partition('fn main()')
        marker = 'impl Decode for Votes {'
        check(sep and unit.count(marker) == 1, 'QC input')
        unit = unit.replace(marker, marker + '\n        #[inline(never)]')
        (tmp/'node.rs').write_text(unit + (HERE/'host.rs').read_text(encoding="utf-8"), encoding="utf-8")
        cfg = ['--cfg', 'private_call'] if private else []
        rustc('--crate-type=bin', '--emit=obj', '-Ccodegen-units=16', '-Crelocation-model=pie',
              '--extern', 'bincode_fork=libbincode_fork.rlib', '--extern', 'support=libsupport.rlib',
              '--extern', 'jem_shim=libjem_shim.rlib', '--crate-name=node', *cfg, 'node.rs')
        funcs = frame['collect_objs'](tmp)
        return (extract(funcs, '5Votes', '6Decode6decode'), extract(funcs, 'dedup_by'),
                extract(funcs, 'RecordQc', '6Decode6decode'))


def slots(t):
    def relas(name):
        s = t.secs[name]
        return struct.iter_unpack('<QQq', t.data[s['offset']:s['offset'] + s['size']])

    actual = {a: dest for a, typ, dest in relas('.rela.dyn') if typ == 8 and a in GOT}
    check(actual == GOT, 'relative slots')
    plt = t.secs['.plt']
    off = plt['offset'] + 0x63f0a50 - plt['address']
    op, displacement = struct.unpack_from('<2si', t.data, off)
    check(op == b'\xff\x25' and 0x63f0a56 + displacement == 0x64ee178, 'PLT jump')
    check((0x64ee178, (6 << 32) | 7, 0) in relas('.rela.plt'), 'JUMP_SLOT')
    name = struct.unpack_from('<I', t.data, t.secs['.dynsym']['offset'] + 6 * 24)[0]
    start = t.secs['.dynstr']['offset'] + name
    check(t.data.startswith(b'_Unwind_Resume\0', start), 'PLT name')
    for _, token, addr in EDGES[:-1]:
        check(GOT.get(addr, addr) in t.fdes, token)


def report(t, built):
    slots(t)
    votes, dedup, caller = built
    parent, calls, _ = base['CASES']['RecordQc']
    parent_body = t.body(parent, t.fdes[parent]['range'])
    base['validate'](caller[0], parent_body, parent, caller[2], calls)
    check(base['calls'](parent_body, parent).get(0x5968e97) == VA, 'caller site')
    check(caller[2][-1]['symbol'] == votes[1] and votes[2][2]['symbol'] == dedup[1], 'bindings')
    rows = []
    for addr, func, edges in [(VA, votes, EDGES), (DEDUP, dedup, [])]:
        body, sym, mask, unwind = func
        target = t.body(addr, t.fdes[addr]['range'])
        check(len(body) == len(target) and t.table[addr] == t.fdes[addr]['fde'], 'extent')
        metrics = tc['validate'](body, target, mask, addr, edges)
        matches = sorted(hex(k) for k, f in t.fdes.items() if f['range'] == len(body)
                         and compare(body, t.body(k, len(body)), mask)['relocation_qualified'])
        rows.append(dict(start=hex(addr), size=len(body), fde=hex(t.table[addr]), symbol=sym,
                         **unwind, source_sha256=sha(body), target_sha256=sha(target), matches=matches,
                         **metrics, relocations=[dict(r, destination=hex(a))
                                                 for r, (_, _, a) in zip(mask, edges)]))
    check(rows[0]['matches'] == ['0x2dd25f0', '0x4de6040', hex(VA)], 'masked twins')
    # Equal instructions alone cannot identify the selected row type.
    for key in rows[0]['matches'][:-1]:
        other = int(key, 16)
        raw = t.body(other, len(votes[0]))
        destinations = [other + r['offset'] + 4 + struct.unpack_from('<i', raw, r['offset'])[0]
                        for r in votes[2]]
        check(all(destinations[i] != EDGES[i][2] for i in (0, 1, 3, 6)), 'ambiguous QC edges')
        rows[0].setdefault('excluded', {})[key] = list(map(hex, destinations))
    check(rows[1]['matches'] == ['0x2318520', '0x5b2d7c0'], 'dedup twins')
    rec = dict(target=dict(path=base['TARGET'], sha256=SHA), windows=2, rows=rows,
               caller=dict(start=hex(parent), site='0x5968e97', symbol=caller[1], sha256=sha(caller[0])),
               got={hex(a): hex(b) for a, b in GOT.items()} | {'0x64ee178': '_Unwind_Resume'})
    rec['unwind'] = frame['verify_records'](rec, t)
    return rec, votes[0] + dedup[0]


def register(rec, blob):
    from vaults_registry_i3925 import upsert_windows, load
    path = str(HERE.relative_to(ROOT))
    evidence, source = path + '/records.json', path + '/bodies.bin'
    row = rec['rows'][0]
    key = 'node115-re005-qc-outlined-votes-4de6470'
    end = VA + row['size']
    check(not any(w['target'] == 'node115' and w['id'] != key and w['start'] < end and
                  w['end'] > VA for w in load()['windows']), 'overlapping window')
    entry = dict(id=key, component='serialization', target='node115', start=VA, end=end,
                 label='bincode_fork outlined QC vote map Decode (0x4de6470)',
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
    print('0x4de6470', row['size'], 'raw', row['raw_equal_bytes'], 'non-reloc', row['equal_non_relocation_bytes'])
    print('0x5b2d7c0 raw', h['size'], 'matches', h['matches'])
    print(rec['unwind'])
    if args.controls:
        check(build() == built, 'second build')
        neg = build(True)[0][0]
        print('private caller only', len(neg), 'bytes')
        check(len(neg) == 450, 'private control')
        body, _, rels, _ = built[0]
        for off in [0, len(body)-1] + [r['offset'] for r in rels]:
            bad = bytearray(t.body(VA, len(body)))
            bad[off] ^= 1
            try:
                tc['validate'](body, bad, rels, VA, EDGES)
            except ValueError:
                continue
            raise ValueError('accepted corruption')
        print('two builds identical, 11 corruptions rejected')
    if args.write:
        (HERE/'records.json').write_text(json.dumps(rec, indent=2) + '\n', encoding="utf-8")
        (HERE/'bodies.bin').write_bytes(blob)
    check(rec == json.loads((HERE/'records.json').read_text(encoding="utf-8")) and
          blob == (HERE/'bodies.bin').read_bytes(), 'committed outputs differ')
    if args.register:
        register(rec, blob)


if __name__ == '__main__':
    main()
