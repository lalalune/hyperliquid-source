#!/usr/bin/env python3
"""Build the vote-action map harness at 4 codegen units twice and compare L1Map::remove with #115 0x4ddc220.

Run from the repository root: python3 -B PACKET/select.py OUT_DIR [--write]
Without --write the fresh census.json and bodies.bin must equal the committed files. The control builds the
unchanged RE-001-node115-alt-vote-maps harness, whose remove keeps the fixed 32-row demotion.
Shared checks come from RE-008-alt-state-decoders/census.py. Nothing built here is executed.
"""
import hashlib, importlib.util, json, os, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
spec = importlib.util.spec_from_file_location('census', 'research/work-items/RE-008-alt-state-decoders/census.py')
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
CONTROL = HERE.parent / 'RE-001-node115-alt-vote-maps'
START = 0x4ddc220
SYMBOL = 'L1MapNtNtB6_6action21ValidatorL1VoteActionNtB6_4VoteE6removeB6_'


def build(manifest, out):
    shutil.rmtree(out, ignore_errors=True)
    env = dict(os.environ, CARGO_TARGET_DIR=str(out.resolve()), CARGO_INCREMENTAL='0',
               RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0')
    cmd = ['cargo', '+1.95.0', 'build', '-q', '--release', '--locked', '--offline', '--manifest-path', str(manifest),
           '--config', 'profile.release.package."vote-maps-probe".codegen-units=4']
    print('$', ' '.join(cmd), flush=True)
    subprocess.run(cmd, check=True, env=env)
    found = []
    for path in sorted((out / 'release/deps').glob('vote_maps_probe-*.o')):
        if path.read_bytes()[:4] == bytes([0x7f]) + b'ELF':
            obj = census.Obj(path)
            found += [(obj, fn) for fn in obj.funcs if fn[0].endswith(SYMBOL)]
    if not (len(found) == 1):
        raise AssertionError(len(found))
    return found[0]


def main():
    out, write = Path(sys.argv[1]), '--write' in sys.argv[2:]
    t = census.Target()
    print('node #115', census.SHA)
    subprocess.run(['rustc', '+1.95.0', '-V'], check=True)
    for path in sorted(HERE.glob('src/**/*.rs')) + [HERE / 'Cargo.toml', HERE / 'Cargo.lock']:
        print(path, hashlib.sha256(path.read_bytes()).hexdigest())
    (obj, fn), (_, fn2) = build(HERE / 'Cargo.toml', out / 'first'), build(HERE / 'Cargo.toml', out / 'second')
    if not (fn[1] == fn2[1]):
        raise AssertionError('two builds differ')
    body, end = fn[1], t.fde[START]
    target = t.read(START, end - START)
    if not (len(body) == end - START):
        raise AssertionError((len(body), end - START))
    counts, bad, _ = census.operand_check(t, obj, fn, START)
    if not (not bad):
        raise AssertionError(bad)
    rows = census.rows_for(fn)
    result = census.byte_progress.compare(body, target, rows)
    if not (result['relocation_qualified']):
        raise AssertionError()
    masked = {r['offset'] + i for r in rows for i in range(4)}
    for i in range(len(body)):
        if i not in masked:
            flipped = body[:i] + bytes([body[i] ^ 1]) + body[i + 1:]
            if not (not census.byte_progress.compare(flipped, target, rows)['relocation_qualified']):
                raise AssertionError()
    print(hex(START), hex(end), 'length', len(body), 'fields', len(rows), 'raw equal', result['raw_equal_bytes'],
          'outside fields', len(body) - len(masked), '/', len(body) - len(masked), 'operands', dict(sorted(counts.items())))
    for r in rows:
        field = int.from_bytes(target[r['offset']:r['offset'] + 4], 'little', signed=True)
        print('   +0x%x type %d -> 0x%x %s' % (r['offset'], r['type'], START + r['offset'] + 4 + field, r['symbol'][:110]))
    _, ctl = build(CONTROL / 'Cargo.toml', out / 'control')
    print('control RE-001-node115-alt-vote-maps (demote below 32 rows):', len(ctl[1]), 'bytes against', len(body))
    if not (len(ctl[1]) != len(body)):
        raise AssertionError()
    window = {'start': START, 'end': end, 'component': 'foundation', 'dependency': None,
              'symbol': 'foundation base/src/l1_map L1Map<ValidatorL1VoteAction, 128-byte value>::remove, no demotion for 304-byte rows [value is a layout stand-in]',
              'offset': 0, 'body_sha256': hashlib.sha256(body).hexdigest(),
              'target_body_sha256': hashlib.sha256(target).hexdigest(), 'raw_equal_bytes': result['raw_equal_bytes'],
              'operands': dict(sorted(counts.items())), 'relocations': [{k: v for k, v in r.items() if k != 'symbol'} for r in rows]}
    doc = {'target_sha256': census.SHA, 'crate': 'vote_maps_probe', 'windows_total': 1, 'bytes_total': end - START,
           'raw_equal_bytes': result['raw_equal_bytes'], 'unique_bodies': 1, 'not_selected': {}, 'windows': [window]}
    text = json.dumps(doc, separators=(',', ':')) + '\n'
    for name, data in (('census.json', text.encode()), ('bodies.bin', bytes(body))):
        if write:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError(name + ' differs from the committed file')
        print(name, hashlib.sha256(data).hexdigest())


if __name__ == '__main__':
    main()
