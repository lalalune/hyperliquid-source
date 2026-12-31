"""Check the checkpoint group against node #115 (read as data, never executed).

  verify.py                    check records.json, no compiler needed
  verify.py --rebuild          build the harness with an empty CARGO_HOME, offline, and compare with records.json
  verify.py --controls         also build the source controls; each must change what the check sees
  verify.py --write            build and write records.json

--keep FOLDER builds there instead of in a temporary folder.
"""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-i3910-storage-reference-check'))
import verify as references  # noqa: E402  (the reference packet; before refs, which extends sys.path)
import refs  # noqa: E402

RECORDS = HERE / 'records.json'
LINKER = HERE.parent / 'RE-012-i3911-gossip-exchange-poll/cc'
TRIPLE = 'x86_64-unknown-linux-gnu'
WINDOWS = [
    # base
    0x1500a60, 0x1500b90, 0x1500d20, 0x15020f0, 0x15024a0, 0x15026e0, 0x15028f0, 0x1502da0, 0x1502f90, 0x1505a50,
    0x1535fd0, 0x1560e30, 0x1561530, 0x1570bf0, 0x1501290, 0x1505de0, 0x15612a0, 0x15623e0,
    # db
    0x1692ab0, 0x1692ca0, 0x1692ff0, 0x16941e0, 0x16957a0, 0x16961b0, 0x1696780, 0x1696b10, 0x1696b90, 0x1696db0,
    0x1696e00, 0x1697060, 0x1698c00, 0x44699c0, 0x5a007c0,
    # instances of the generic parts of db in the crates that use them
    0x4468e30, 0x25d3f20, 0x59ffa30, 0x44dbed0, 0x25eb3b0, 0x5a2edc0, 0x44681e0, 0x38b3830, 0x57c4420, 0x57c42d0,
    # the retention of old checkpoints
    0x38c51f0]
# feature: (window, field); without a field the window must no longer compile to the code of #115
CONTROLS = {
    'neg_unwrap_or': (0x1502f90, None),
    'neg_empty_slice': (0x1505a50, None),
    'neg_inline_new': (0x15028f0, None),
    'neg_inline_ok': (0x1535fd0, None),
    'neg_property_name': (0x1692ff0, 'data'),
}


def build(folder, feature=None):
    env = dict(os.environ, CARGO_HOME=str(folder / 'home'), CARGO_INCREMENTAL='0', CARGO_NET_OFFLINE='true',
               CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=str(LINKER), RUSTFLAGS='')
    (folder / 'home').mkdir(parents=True, exist_ok=True)
    out = folder / 't' / TRIPLE / 'release/deps'
    for old in out.glob('app-*.objs/*'):
        old.unlink()
    for old in out.glob('app-*'):
        old.rmdir() if old.is_dir() else old.unlink()
    command = ['cargo', '+1.95.0', 'build', '-j4', '--release', '--offline', '--locked', '--target', TRIPLE,
               '--target-dir', str(folder / 't'), '--manifest-path', str(HERE / 'harness/app/Cargo.toml')]
    run = subprocess.run(command + (['--features', feature] if feature else []), env=env, capture_output=True, text=True)
    refs.require(run.returncode == 0, run.stderr[-3000:])
    return out


def compare(target, library, folder, wanted):
    rows = [dict(r, harness='checkpoint-group') for r in refs.windows(folder, target, wanted, library)]
    rows = refs.best(rows)
    for row in rows:
        del row['body']
        for f in row['fields']:
            if 'location' in f['compiled']:
                f['compiled']['location'][0] = refs.path_tail(f['compiled']['location'][0])
    return rows


def damaged(target, records):
    """Three damaged records must be refused."""
    def refused(change):
        bad = copy.deepcopy(next(r for r in records if r['start'] == '0x1692ca0'))
        change(bad)
        try:
            references.check(target, bad)
        except (ValueError, SystemExit, AssertionError):
            return True
        return False
    call = next(i for i, f in enumerate(next(r for r in records if r['start'] == '0x1692ca0')['fields'])
                if f['class'] == 'code')
    for change in (lambda r: r.update(sha256='0' * 64),
                   lambda r: r['fields'][call].update(to=hex(int(r['fields'][call]['to'], 16) + 16)),
                   lambda r: r['fields'][call]['compiled'].update(sha256='0' * 64)):
        refs.require(refused(change), 'a damaged record was accepted')


def main(args):
    target = refs.Target()
    if set(args) & {'--rebuild', '--controls', '--write'}:
        with tempfile.TemporaryDirectory(prefix='checkpoint-group-') as temporary:
            folder = Path(args[args.index('--keep') + 1] if '--keep' in args else temporary).resolve()
            library = refs.placer.library()
            rows = compare(target, library, build(folder), WINDOWS)
            text = '[\n' + ',\n'.join(json.dumps(r, separators=(',', ':'), sort_keys=True) for r in rows) + '\n]\n'
            if '--write' in args:
                RECORDS.write_text(text)
            refs.require(RECORDS.read_text() == text, 'the build differs from records.json')
            print(f'rebuilt {len(rows)} windows as recorded')
            for name, (start, wanted) in CONTROLS.items() if '--controls' in args else ():
                have = compare(target, library, build(folder, name), [start])
                if wanted is None:
                    refs.require(not have, f'{name}: {start:#x} still has the code of #115')
                    print(f'control {name}: {start:#x} no longer has the code of #115')
                else:
                    old = next(r for r in rows if r['start'] == hex(start))
                    changed = [hex(f['offset']) for f, g in zip(have[0]['fields'], old['fields'])
                               if g['class'] == wanted and f['class'] not in refs.SAME]
                    refs.require(changed, f'{name}: no field of {start:#x} changed')
                    print(f'control {name}: {start:#x} keeps its code, fields {", ".join(changed)} are refused')
    records = json.loads(RECORDS.read_text())
    refs.require([r['start'] for r in records] == [hex(s) for s in sorted(WINDOWS)], 'windows')
    for record in records:
        references.check(target, record)
    damaged(target, records)
    print('PASS', references.summary(records), '(3 damaged records refused)')


if __name__ == '__main__':
    main(sys.argv[1:])
