#!/usr/bin/env python3
"""Build and test every registered #115 crate from its committed lock, offline.

`--run ROOT_TMP` tests every first-party Cargo.lock under the implementation
paths in research/components.json with an empty CARGO_HOME, so nothing can come
from a package cache, and writes builds.tsv. Without it the committed builds.tsv
is checked against the README table and the current tree:
  - each Cargo path has a manifest and a lock;
  - two later risk probes compile via rustc against existing locked crates;
    verify their reviewed inputs separately, without extending builds.tsv;
  - a lock with registry packages must be one recorded as failing here.
New crates may appear after the snapshot; they are counted, not rejected.
"""
import argparse, collections, concurrent.futures, json, os, re, shutil, subprocess, sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from verify_packets import digest, parse_manifest

TABLE = PACKET / 'builds.tsv'
HEADER = 'component\tcrate\tregistry_packages\tresult\ttests_passed\ttests_failed'


# These post-snapshot probes use rustc --extern with rlibs from a locked
# sibling. The price probe also includes the book-chain main.rs as a module.
DIRECT_RUSTC = {
    'src/node115-risk-spot-price-route': ('src/node115-risk-book-chain', 'src/main.rs', 'route.bin'),
    'src/node115-risk-spot-prune': ('src/node115-risk-spot-keyed-refresh', 'main.rs', 'prune.bin'),
}


def check_direct_rustc(path):
    provider, entry, binary = DIRECT_RUSTC[path]
    packet = 'research/work-items/RE-007-' + path.removeprefix('src/node115-')
    required = {f'{path}/main.rs', f'{path}/ext.rs', f'{provider}/{entry}',
                f'{provider}/Cargo.toml', f'{provider}/Cargo.lock',
                f'{packet}/build.sh', f'{packet}/records.json', f'{packet}/{binary}'}
    tracked = subprocess.check_output(['git', 'ls-files', '--', path, *sorted(required)],
                                      cwd=ROOT, text=True).splitlines()
    if set(tracked) != required or any((ROOT / path / f).exists() for f in ('Cargo.toml', 'Cargo.lock')):
        raise ValueError(f'Direct rustc input set changed: {path}')
    pins = {rel: want for want, rel in parse_manifest(PACKET / 'MANIFEST.sha256')}
    for rel in sorted(required):
        full = ROOT / rel
        if not full.is_file() or digest(full) != pins.get(os.path.relpath(full, PACKET)):
            raise ValueError(f'Direct rustc input changed: {rel}')


def crates():
    """[(component, registered path, [lock directories])] from the registry and Git."""
    tracked = subprocess.check_output(['git', 'ls-files', 'src'], cwd=ROOT, text=True).split('\n')
    locks = [f.rsplit('/', 1)[0] for f in tracked if f.endswith('/Cargo.lock') and '/vendor/' not in f]
    registry = json.loads((ROOT / 'research/components.json').read_text())['components']
    return [(c['id'], path, sorted(x for x in locks if x == path or x.startswith(path + '/')))
            for c in registry for path in c['implementation_paths']]


def registry_packages(crate):
    return (ROOT / crate / 'Cargo.lock').read_text().count('\nsource = "registry+')


def test(crate, work):
    home, target = work / 'cargo-home', work / crate.replace('/', '_')
    home.mkdir(parents=True, exist_ok=True)
    env = {k: v for k, v in os.environ.items() if not k.startswith('CARGO')}
    env.update(CARGO_HOME=str(home), CARGO_TERM_COLOR='never')
    done = subprocess.run(
        ['cargo', '+1.95.0', 'test', '--offline', '--locked', '--no-fail-fast', '--manifest-path',
         str(ROOT / crate / 'Cargo.toml'), '--target-dir', str(target)],
        env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    shutil.rmtree(target, ignore_errors=True)
    passed, failed = (sum(map(int, re.findall(rf'(\d+) {word};', done.stdout))) for word in ('passed', 'failed'))
    result = 'pass' if done.returncode == 0 else 'tests fail' if failed else 'does not build'
    if result != 'pass':
        (work / (crate.replace('/', '_') + '.log')).write_text(done.stdout)
    return result, passed, failed


def run(work, jobs):
    todo = [(name, crate) for name, _, locks in crates() for crate in locks]
    # A path can belong to several components; build it once, or the runs share a directory.
    unique = sorted({crate for _, crate in todo})
    with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        results = dict(zip(unique, pool.map(lambda crate: test(crate, work), unique)))
    rows = ['\t'.join(map(str, (name, crate, registry_packages(crate), *results[crate])))
            for name, crate in todo]
    TABLE.write_text('\n'.join([HEADER, *rows]) + '\n')


def load():
    lines = TABLE.read_text().splitlines()
    if lines[0] != HEADER:
        raise ValueError('builds.tsv header changed')
    rows = [line.split('\t') for line in lines[1:]]
    return [(c, p, int(n), r, int(a), int(b)) for c, p, n, r, a, b in rows]


def summary(rows):
    table = collections.OrderedDict()
    for name, _, _, result, passed, _ in rows:
        row = table.setdefault(name, [0, 0, 0, 0])
        row[0] += 1
        row[1] += result == 'pass'
        row[2] += passed
        row[3] += result == 'pass' and not passed
    return table


def check(rows, readme, tree):
    failing = {crate for _, crate, _, result, _, _ in rows if result != 'pass'}
    for name, (total, good, passed, empty) in summary(rows).items():
        if f'| `{name}` | {total} | {good} | {passed:,} | {empty} |' not in readme:
            raise ValueError(f'README row differs from builds.tsv: {name}')
    known = {crate for _, crate, *_ in rows}
    for name, path, locks in tree:
        if name == 'risk' and path in DIRECT_RUSTC and path not in known and not locks:
            check_direct_rustc(path)
            continue
        if path not in locks:
            raise ValueError(f'Registered path has no tracked lock: {path}')
        if not (ROOT / path / 'Cargo.toml').is_file():
            raise ValueError(f'Registered path has no manifest: {path}')
        for crate in locks:
            if crate in known - failing and registry_packages(crate):
                raise ValueError(f'Lock now needs the registry: {crate}')
    return len(known), len(failing), sum(crate not in known for _, _, locks in tree for crate in locks)


def controls(rows, readme, tree):
    name, crate, n, _, a, b = rows[0]
    trials = [([(name, crate, n, 'does not build', a, b), *rows[1:]], readme, tree),
              (rows[1:], readme, tree),
              (rows, readme, [*tree, ('foundation', 'src/no-such-crate', [])])]
    rejected = 0
    for trial in trials:
        try:
            check(*trial)
        except ValueError:
            rejected += 1
    if rejected != len(trials):
        raise AssertionError(f'Only {rejected}/{len(trials)} negative controls rejected')
    return rejected


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--run', type=Path, metavar='ROOT_TMP')
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    if args.run:
        run(args.run.resolve(), args.jobs)
        for name, row in summary(load()).items():
            print(f'| `{name}` | {row[0]} | {row[1]} | {row[2]:,} | {row[3]} |')
        return
    rows, readme, tree = load(), (PACKET / 'README.md').read_text(), crates()
    total, failing, new = check(rows, readme, tree)
    print(f'{total - failing}/{total} recorded crates build and pass offline; {new} newer crates not in the snapshot.')
    direct = sum(path in DIRECT_RUSTC and not locks for _, path, locks in tree)
    print(f'{direct} later direct rustc probes checked separately (inputs only, no build credit).')
    print(f'Negative controls rejected ({controls(rows, readme, tree)}/3).')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError) as error:
        print(f'recheck: {error}', file=sys.stderr)
        sys.exit(1)
