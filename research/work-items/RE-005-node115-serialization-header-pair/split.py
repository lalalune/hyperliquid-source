"""RE-005 #3929. Per-phase ThinLTO comparison of both #115 header readers."""
import argparse
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

import rebuild as h

HERE, ROOT, LOW, HIGH = h.HERE, h.ROOT, h.LOW, h.HIGH
check, sha = h.check, h.sha
three = runpy.run_path(str(HERE.parent/'RE-005-node115-serialization-three-codecs/rebuild.py'))


def build(out, a):
    flags, libs, opts = h.prepare(out, a == HIGH)
    node = out/'node.rs'
    node.write_text(node.read_text().replace('fn main()', '#[inline(never)] pub fn roots()'))
    (out/'main.rs').write_text('fn main() { node::roots() }\n')
    common = flags+['--edition=2021', *libs]
    subprocess.run(common+['-Ccodegen-units=16', '-Cembed-bitcode=yes', '--crate-type=rlib',
                           *opts, '-Crelocation-model=pie', '-Cllvm-args=-simplifycfg-sink-common=false',
                           'node.rs'], cwd=out, check=True)
    subprocess.run(common+['-Ccodegen-units=4', '--extern', 'node=libnode.rlib', '-Ldependency=.',
                           '-Clto=thin', '-Csave-temps', '--emit=link',
                           '-Cllvm-args=-max-phi-entries-increase-after-removing-empty-block=0',
                           'main.rs'], cwd=out, check=True)
    funcs = list(h.frame['collect_objs'](out))
    found, = [u for u in funcs if '11BlockHeaderNt' in u[2] and '6Decode6decode' in u[2]]
    return funcs, *found


def measure(t, a):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        row, b = h.measure(t, a, build(Path(tmp), a))
    check(len(b) == row['target_size'], 'extent')
    z = t.body(a, len(b))
    rels = row.pop('fields')
    for r in rels:
        r['destination'] = r.pop('dest')
    result = h.compare(b, z, rels)
    check(result['relocation_qualified'] == (a == HIGH), 'qualification changed')
    if a == HIGH:
        check(all(a+r['object_pc'] == int(r['target_pc'], 16) for r in rels), 'reference alignment')
        check(three['check_body'](a, b, z, rels) == result, 'bindings')
    row.update(row.pop('frame'))
    row.update(relocations=rels, **result)
    return row, b


def register(report, blob):
    from vaults_registry_i3925 import load, upsert_windows
    source = str((HERE/'split.bin').relative_to(ROOT))
    evidence = str((HERE/'split.json').relative_to(ROOT))
    row = report['rows'][1]
    key = 'node115-re005-codec-59d5ea0'
    end = HIGH+row['size']
    check(row['start'] == hex(HIGH) and row['relocation_qualified'], 'upper only')
    check(not any(w['target'] == 'node115' and w['id'] != key and w['start'] < end and HIGH < w['end']
                  for w in load()['windows']), 'overlap')
    entry = dict(id=key, component='serialization', target='node115', start=HIGH, end=end,
                 label='bincode_fork BlockHeader decoder with BlockParent (0x59d5ea0)',
                 source_kind='first-party clean-room rebuild',
                 boundary_basis='Complete #115 FDE, caller, CIE, CFA and LSDA verified, rustc 1.95.0',
                 target_body_sha256=row['target_sha256'], evidence=evidence,
                 source=dict(path=source, encoding='binary', offset=row['offset'],
                             length=row['size'], body_sha256=row['sha256']),
                 relocations=dict(path=evidence, pointer=['rows', 1, 'relocations']))
    print('replaced, added', upsert_windows([entry], 'research/byte-windows/fp-serialization.json',
                                           {source: sha(blob), evidence: sha((ROOT/evidence).read_bytes())}))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    parser.add_argument('--register', action='store_true')
    args = parser.parse_args()
    data = (ROOT/h.TARGET).read_bytes()
    check(sha(data) == h.SHA, 'target')
    t = h.frame['Target'](data)
    print('Linux x86-64 node #115', h.SHA)
    report = dict(target=dict(path=h.TARGET, sha256=h.SHA), got=h.bundle['bindings'](t), windows=2, rows=[])
    blob = b''
    for a in (LOW, HIGH):
        row, b = measure(t, a)
        check((row, b) == measure(t, a), 'repeat build')
        row['offset'] = len(blob)
        report['rows'].append(row)
        blob += b
        h.controls(t, a, row)
        print(hex(a), 'raw', row['raw_equal_bytes'], '/', len(b), 'outside fields',
              row['equal_non_relocation_bytes'], '/', row['non_relocation_bytes'],
              'qualified', row['relocation_qualified'])
        print('matched helpers', [x['target'] for x in row['helpers'].values() if x.get('relocation_qualified')])
        if a == HIGH:
            three['controls'](t, row, b)
            print('rejected', len(b), 'bit flips, truncation, changed CFA, extent and LSDA')
    print('unwind', h.frame['verify_records'](report, t))
    for name, content in [('split.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()), ('split.bin', blob)]:
        if args.write:
            (HERE/name).write_bytes(content)
        check((HERE/name).read_bytes() == content, name+' drift')
        print(sha(content), name)
    if args.register:
        register(report, blob)


if __name__ == '__main__':
    main()
