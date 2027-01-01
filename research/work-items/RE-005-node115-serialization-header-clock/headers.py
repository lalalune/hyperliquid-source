"""RE-005 #3929. Compare the two timestamp subgraphs in their header builds."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
BASE = ROOT/'research/work-items'
PREFIX = 'RE-005-node115-serialization-'
sys.path.insert(0, str(BASE/(PREFIX+'header-inline-address')))
import replay
from replay import h, three, sha, check

LOWER = {0x4ece880: 0x26e2c30, 0x5659e00: 0x2935ae0, 0x5821150: 0x2cd79c0,
         0x928918: 0x5fdc8c, 0x935bcc: 0x60be7c}


def placement(high):
    # Give the verifier a private set of addresses for each ELF placement.
    spec = importlib.util.spec_from_file_location('reader', BASE/(PREFIX+'time-readers')/'readers.py')
    r = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(r)
    if not high:
        r.STAMP, r.SIGNED, r.NS = LOWER[r.STAMP], LOWER[r.SIGNED], LOWER[r.NS]
        r.EDGES = {LOWER.get(a, a): [LOWER.get(x, x) for x in edges] for a, edges in r.EDGES.items()}
    return r


def build(out, lib, r, high, direct=False, mask=None):
    out.mkdir()
    flags = ['rustc', '+1.95.0', '-Copt-level=3', '-Coverflow-checks=yes',
             '-Csymbol-mangling-version=v0', '-Adead_code', '-Ldependency='+str(lib.parent),
             '--extern', 'chrono='+str(lib)]
    src = h.fork()
    src = src[:src.index('impl IntegerType {')]+r.signed(True)+src[src.index('pub fn scalar32'):]
    src += (BASE/(PREFIX+'peer-chain')/'roots.rs').read_text()
    variant = h.variant(src)
    if mask is not None:
        variant = variant[variant.index('#[inline(never)] pub fn variant'):]
        for j, func in enumerate(('invalid_varint_discriminant', 'varint_decode_u32_slow')):
            token = 'pub fn '+func+'<'
            check(src.count(token) == 1, 'helper '+func)
            if mask & (1 << j):
                src = src.replace(token, '#[rustc_nounwind] '+token)
        if mask:
            src = '#![feature(rustc_attrs)]\n'+src
    libs = []
    for name, code in [('bincode_fork', src), ('jem_shim', h.tc['JEM'].read_text()),
                       ('support', (h.tc['QC']/'support.rs').read_text()+(h.TC/'timed.rs').read_text())]:
        (out/(name+'.rs')).write_text(code)
        edition = '2024' if name == 'jem_shim' else '2021'
        env = os.environ.copy()
        env.pop('RUSTC_BOOTSTRAP', None)
        if mask and name == 'bincode_fork':
            env['RUSTC_BOOTSTRAP'] = name
        subprocess.run(flags+['--edition='+edition, '--crate-name='+name,
                              '--crate-type=rlib', '-Cembed-bitcode=yes',
                              '-Ccodegen-units=1', name+'.rs'], cwd=out, env=env, check=True)
        libs += ['--extern', f'{name}=lib{name}.rlib']
    (out/'variant.rs').write_text(variant)
    (out/'main.rs').write_text('fn main() { node::roots() }\n')
    common = flags+['--edition=2021', *libs]
    rlib = ['-Cembed-bitcode=yes', '--crate-type=rlib', '-Crelocation-model=pie']
    node = h.consumer(high)
    if direct:
        node = node.replace('bh::variant(d)?', 'u32::decode(d)?')
    if high:
        node = node.replace('fn main()', '#[inline(never)] pub fn roots()')
        opts = ['--cfg', 'upper', '-Cllvm-args=-simplifycfg-sink-common=false']
    else:
        node = replay.concrete(node)
        shutil.copyfile(replay.HERE/'wire.rs', out/'wire.rs')
        subprocess.run(common+rlib+['-Ccodegen-units=1', 'wire.rs'], cwd=out, check=True)
        common += ['--extern', 'wire=libwire.rlib']
        opts = []
    node = node.replace('pub fn roots() {', 'pub fn roots() { std::hint::black_box(bincode_fork::slow_paths());')
    (out/'node.rs').write_text(node)
    subprocess.run(common+rlib+['-Ccodegen-units=16', *opts, 'node.rs'], cwd=out, check=True)
    subprocess.run(common+['-Ccodegen-units=4', '--extern', 'node=libnode.rlib', '-Ldependency=.',
                           '-Clto=thin', '-Csave-temps', '--emit=link',
                           '-Cllvm-args=-max-phi-entries-increase-after-removing-empty-block=0',
                           'main.rs'], cwd=out, check=True)
    funcs = list(h.frame['collect_objs'](out))
    found, = [u for u in funcs if '11BlockHeader' in u[2] and '6decode' in u[2]]
    return funcs, *found


def header(t, a, built):
    row, b = h.measure(t, a, built)
    rels = row.pop('fields')
    for r in rels:
        r['destination'] = r.pop('dest')
        check(a+r['object_pc'] == int(r['target_pc'], 16), 'reference alignment')
    row.update(row.pop('frame'))
    row.update(body=b.hex(), relocations=rels, **three['check_body'](a, b, t.body(a, len(b)), rels))
    return row


def record(t, slots, out, lib, high):
    r = placement(high)
    a = h.HIGH if high else h.LOW
    built = build(out/hex(a), lib, r, high)
    root = header(t, a, built)
    h.controls(t, a, root)
    trace = r.trace(t, slots, built[0])
    by_start = {int(row['start'], 16): row for row in trace['rows']}
    stamp, tag = [x for x in root['relocations'] if int(x['destination'], 16) in (r.STAMP, r.NS)]
    check(stamp['symbol'] in by_start[r.STAMP]['symbols'], 'timestamp symbol')
    check(by_start[r.STAMP]['relocations'][1]['symbol'] in by_start[r.NS]['symbols'], 'nanos symbol')
    if high:
        check(tag['symbol'] not in by_start[r.NS]['symbols'], 'separate variant')
        obj, sec = r.get(built[0], tag['symbol'])
        check(len(obj.section(sec)) == 235, 'variant changed')
        root['tag_gap'] = dict(body=obj.section(sec).hex(), fields=list(h.bundle['relocations'](obj, sec)))
    else:
        check(tag['symbol'] in by_start[r.NS]['symbols'], 'shared tag')
    return [root]+trace['rows']


def negative(t, slots, out, lib):
    r = placement(True)
    funcs, o, i, name = build(out/'direct', lib, r, True, direct=True)
    fields = list(h.bundle['relocations'](o, i))
    reader = next(row for row in r.trace(t, slots, funcs)['rows'] if row['start'] == hex(r.NS))
    check(fields[4]['symbol'] in reader['symbols'], 'shared tag control')
    check(len(o.section(i)) == 1677 != t.fdes[h.HIGH]['range'], 'header control')
    return dict(symbol=name, body=o.section(i).hex(), fields=fields, tag=reader['sha256'])


def capture(t, slots):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        out = Path(tmp)
        lib = placement(True).chrono(out)
        rows = {}
        for high in (False, True):
            for row in record(t, slots, out, lib, high):
                a = int(row['start'], 16)
                if a in rows:
                    check(a in (0x1628f50, 0x5822490, 0x58225c0, 0x5822700), 'unexpected overlap')
                    check(rows[a] == row, 'shared records '+hex(a))
                else:
                    rows[a] = row
        check(len(rows) == 12, 'distinct starts')
        return dict(target=dict(path=h.TARGET, sha256=h.SHA), windows=len(rows),
                    rows=list(rows.values()), direct=negative(t, slots, out, lib))


def report(t, rec):
    print('frames', h.frame['verify_records'](rec, t))
    rows = rec['rows']
    twins = LOWER | {lo: hi for hi, lo in LOWER.items()}
    rejected = 0
    for row in rows:
        a, b = int(row['start'], 16), bytes.fromhex(row['body'])
        three['controls'](t, row, b)
        for j, field in enumerate(row['relocations']):
            dest = int(field['destination'], 16)
            if dest in twins:
                bad = list(row['relocations'])
                bad[j] = dict(field, destination=hex(twins[dest]))
                three['require_failure'](lambda: three['check_body'](a, b, t.body(a, len(b)), bad))
                rejected += 1
        print(row['start'], hex(a+len(b)), row['raw_equal_bytes'], len(b),
              row['non_relocation_bytes'], len(row['relocations']))
    check(rejected == 12, 'sibling controls')
    print('size raw fixed fields hashes', *(sum(r[k] for r in rows) for k in
          ('size', 'raw_equal_bytes', 'non_relocation_bytes')), sum(len(r['relocations']) for r in rows),
          len({row['sha256'] for row in rows}))
    print('rejected', rejected, 'sibling substitutions, byte, extent, CFA, LSDA, tag, cleanup and table mutations')
    print('upper header/tag 1654/235, direct 1677/243, target 1654/243')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    buf = (ROOT/h.TARGET).read_bytes()
    check(sha(buf) == h.SHA, 'target')
    t = h.frame['Target'](buf)
    print('Linux x86-64 node #115', h.SHA)
    slots = {a: d for a, k, d in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')) if k == 8}
    rec = capture(t, slots)
    check(rec == capture(t, slots), 'repeat build')
    report(t, rec)
    raw = (json.dumps(rec, indent=1, sort_keys=True)+'\n').encode()
    path = HERE/'records.json'
    if args.write:
        path.write_bytes(raw)
    check(path.read_bytes() == raw, 'record drift')
    print(sha(raw), path.name)


if __name__ == '__main__':
    main()
