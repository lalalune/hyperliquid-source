#!/usr/bin/env python3
"""RE-002 #11364: rebuild the harnesses of the unwind comparison and keep their record bytes.

The unwind comparison (../RE-002-node115-unwind-comparison) kept only a hash of each compiled record.
This script rebuilds the harness that gave each equal record, finds the same function by symbol,
requires the same code and the same record hash again, and stores the record bytes as they are in
the object: the FDE from .eh_frame and its exception table from .gcc_except_table, with the
relocations inside them. It reads nothing from the node except to check the binding.

  extract.py --plan                      harnesses by FDE bytes per package built, as plan.tsv
  extract.py --run [--limit SECONDS] [--only PREFIX...]
                                         build them in plan order; one JSON per harness in OUT

OUT is work/unwind-data/extract/. Builds use at most JOBS (default 3) cargo jobs.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time


def _raise_walk_error(error):
    raise error

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402

SPEC = importlib.util.spec_from_file_location('unwind_comparison', ROOT / 'research/work-items/RE-002-node115-unwind-comparison/compare.py')
compare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(compare)

COMPARISON = ROOT / 'research/work-items/RE-002-node115-unwind-comparison'
OUT = ROOT / 'work/unwind-data/extract'
TRIPLE = compare.TRIPLE
JOBS = int(os.environ.get('JOBS', '3'))
def variant(name):
    """A harness name and its build variant: 'X@16' is the rematch profile, 'X@N k=v' builds X with N
    codegen units and --cfg k="v" (the kept builds that amend.py added to the comparison)."""
    if '@' not in name.rsplit('/', 1)[-1]:
        return name, None
    base, tail = name.rsplit('@', 1)
    return base, tail


def variant_env(tail):
    if tail == '16':
        return dict(REMATCH)
    units, *cfgs = tail.split()
    flags = ''.join(' --cfg {}="{}"'.format(*c.split('=', 1)) if '=' in c else f' --cfg {c}' for c in cfgs)
    return dict(CARGO_PROFILE_RELEASE_CODEGEN_UNITS=units, EXTRA_RUSTFLAGS=flags)


# The rematch run built "@16" harnesses with this profile, set through the environment.
REMATCH = dict(CARGO_PROFILE_RELEASE_CODEGEN_UNITS='16', CARGO_PROFILE_RELEASE_LTO='thin',
               CARGO_PROFILE_RELEASE_OPT_LEVEL='3', CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS='true',
               CARGO_PROFILE_RELEASE_DEBUG='0', CARGO_INCREMENTAL='0')
# The RocksDB probe with the lock of the RocksDB source-link packet, as the comparison built it.
ROCKSDB = 'work/native/rocksdb0210-zlib131'


def table(name):
    rows = [line.split('\t') for line in (COMPARISON / name).read_text().splitlines()]
    return [r for r in rows if len(r) > 1]


def assignments():
    """Harness name -> [(start, symbol, record hash)] of the equal records that identify their function."""
    harnesses = {r[0]: r[1] for r in table('harnesses.tsv')[1:]}
    symbols = {r[0]: r[1] for r in table('symbols.tsv')}
    out = {}
    for start, result, ident, _, literal, harness, symbol in table('results.tsv')[1:]:
        if result == 'equal' and int(literal) >= compare.WEAK:
            out.setdefault(harnesses[harness], []).append((int(start, 16), symbols[symbol], ident))
    return out


def packages(name):
    """Packages a harness build compiles: the entries of its Cargo.lock, 1 for a file or an rlib."""
    if name.startswith('sysroot/') or variant(name)[0].endswith('.rs'):
        return 1
    lock = variant(name)[0] + '/Cargo.lock'
    if name == ROCKSDB:
        lock = 'research/work-items/rocksdb-snappy-source-link/rocksdb-zlib131.lock'
    path = ROOT / lock
    text = path.read_text() if path.is_file() else subprocess.run(
        ['git', '-C', str(ROOT), 'show', f'HEAD:{lock}'], capture_output=True, text=True).stdout
    return max(1, text.count('[[package]]'))


def plan(target):
    """Harnesses by FDE bytes per package built, the build cost known before building."""
    rows = []
    for name, wanted in assignments().items():
        size = sum(compare.record_bytes(target, start)[0] for start, _, _ in wanted)
        rows.append((size, len(wanted), packages(name), name))
    rows.sort(key=lambda r: (-r[0] / r[2], r[3]))
    (OUT.parent / 'plan.tsv').write_text('fde_bytes\twindows\tpackages\tharness\n'
                                         + ''.join('\t'.join(map(str, r)) + '\n' for r in rows))
    return rows


def slug(name):
    return re.sub(r'[^A-Za-z0-9_.@-]+', '__', name)


def fields(obj, section, lo, hi):
    """Relocations inside [lo, hi) of a section: (offset from lo, kind, symbol, addend)."""
    return sorted((at - lo, kind, obj.symbol(sym), add) for at, (kind, sym, add) in obj.relocations(section).items()
                  if lo <= at < hi)


def records(blobs, wanted, target):
    """Record bytes of every wanted window that a compiled function gives again.

    wanted: record hash -> starts. A compiled function counts for a window if its record has the
    window's hash, its size is the window's and its code is equal outside relocation fields. Symbol
    names are not used: they hash the path of the checkout, which differs between the two hosts.
    """
    found = {}
    for blob in blobs:
        obj = unwind.Object(blob)
        for names, shndx, offset, size in obj.functions():
            frame = obj.frame(shndx, offset)
            if not frame:
                continue
            ident = compare.digest(frame)
            hits = [s for s in wanted.get(ident, ()) if s not in found and target.fdes[s]['end'] - s == size]
            if not hits:
                continue
            body, masks = obj.body(shndx, offset, size)
            for start in hits:
                code = target.body(start, size)
                if not (unwind.same_code(body, masks, code) and obj.relaxed(shndx, offset, body, code)):
                    continue
                i, pos, end, (cie_blob, cie), cie_at = obj._sites[shndx, offset]
                data = obj.section(i)
                row = dict(start=start, symbol=names[0], record=ident, fde=data[pos:end].hex(),
                           fde_relocations=fields(obj, i, pos, end), cie=cie_blob.hex(),
                           cie_relocations=fields(obj, i, cie_at, cie_at + len(cie_blob)), lsda=None)
                rels = obj.relocations(i)
                if cie['lsda_encoding'] is not None and pos + 17 in rels:
                    section, at = obj.place(rels[pos + 17])
                    length = len(frame['lsda'])
                    row.update(lsda=obj.section(section)[at:at + length].hex(),
                               lsda_relocations=fields(obj, section, at, at + length))
                found[start] = row
    return found


def cargo_build(crate, env):
    words = ('build', f'-j{JOBS}', '--release', '--offline', '--locked', '--target', TRIPLE)
    note = compare.cargo(crate, env, *words)
    if 'no matching package' in note or 'failed to' in note or 'unable to' in note:
        compare.cargo(crate, env, 'fetch', '--offline', '--locked')
        note = compare.absent(compare.cargo(crate, env, *words))
    return note


CAP = int(float(os.environ.get('TARGET_CAP_GB', '1.5')) * 2**30)


def size_of(folder):
    """Bytes under folder."""
    total = 0
    for base, _, files in os.walk(folder, onerror=_raise_walk_error):
        for name in files:
            try:
                total += os.lstat(os.path.join(base, name)).st_size
            except OSError:
                pass
    return total


def packets():
    """Packet folders in HEAD, present on disk or not (the checkout may be sparse)."""
    run = subprocess.run(['git', '-C', str(ROOT), 'ls-tree', '--name-only', 'HEAD', 'research/work-items/'],
                         capture_output=True, text=True, check=True)
    return {line.rsplit('/', 1)[1] for line in run.stdout.split()}


def add_packets(missing):
    """Add packet folders to a sparse checkout."""
    listed = subprocess.run(['git', '-C', str(ROOT), 'sparse-checkout', 'list'], capture_output=True, text=True)
    if listed.returncode:
        return []  # not a sparse checkout
    have = set(listed.stdout.split())
    missing = sorted(n for n in missing if f'/research/work-items/{n}/' not in have)
    if missing:
        subprocess.run(['git', '-C', str(ROOT), 'sparse-checkout', 'add',
                        *(f'/research/work-items/{n}/' for n in missing)], check=True, capture_output=True)
    return missing


def checkout_needed(folder, names):
    """In a sparse checkout, add the harness's packet and every packet that its files name."""
    base = ROOT / 'research/work-items'
    added = set(add_packets([folder.relative_to(base).parts[0]])) if folder.is_relative_to(base) else set()
    todo = [folder]
    while todo:
        seen = set()
        for path in todo:
            files = [path] if path.is_file() else [f for f in path.rglob('*') if f.is_file() and f.suffix in
                                                    ('.toml', '.rs', '.c', '.cc', '.h', '.lock', '') and f.stat().st_size < 1 << 20]
            for f in files:
                seen |= set(re.findall(r'[A-Za-z0-9][\w.-]+', f.read_text(errors='replace'))) & names
        missing = add_packets(seen - added)
        added |= set(missing)
        todo = [ROOT / 'research/work-items' / n for n in missing]
    return sorted(added)


def build(name, target_dir):
    """Objects of one harness, built as the comparison built it, and the first error line."""
    if name.startswith('sysroot/'):
        base = subprocess.run([compare.RUSTC, '+1.95.0', '--print', 'sysroot'], capture_output=True, text=True, check=True)
        lib = Path(base.stdout.strip()) / 'lib/rustlib' / TRIPLE / 'lib'
        path = [p for p in lib.glob('*.rlib') if 'sysroot/' + p.name.rsplit('-', 1)[0] + '.rlib' == name]
        return (list(compare.archive(path[0])) if path else []), ('' if path else 'no such rlib')
    if variant(name)[0].endswith('.rs'):  # a single file; a variant suffix does not change its build here
        with tempfile.TemporaryDirectory(dir=OUT.parent) as folder:
            blob, note = compare.compile_file(ROOT / variant(name)[0], Path(folder) / 'probe.o')
        return ([blob] if blob else []), note
    crate, tail = variant(name)
    extra = variant_env(tail) if tail else {}
    if name == ROCKSDB and not (ROOT / ROCKSDB).exists():
        add_packets(['RE-002-node115-native-libs-wave2-census', 'RE-002-node115-rocksdb-snappy-source-link'])
        shutil.copytree(ROOT / 'research/work-items/RE-002-node115-native-libs-wave2-census/rocksdb0210', ROOT / ROCKSDB)
        shutil.copy(ROOT / 'research/work-items/RE-002-node115-rocksdb-snappy-source-link/rocksdb-zlib131.lock',
                    ROOT / ROCKSDB / 'Cargo.lock')
    crate = ROOT / crate
    if not (crate / 'Cargo.toml').exists():
        return [], 'no Cargo.toml'
    extra = dict(extra)
    flags = compare.FLAGS + extra.pop('EXTRA_RUSTFLAGS', '')
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir), RUSTFLAGS=flags, **extra)
    note = cargo_build(crate, env)
    blobs = list(compare.objects(target_dir / TRIPLE))
    for pattern in ('*.o', '*.bc'):
        for path in (target_dir / TRIPLE).rglob(pattern):
            path.unlink()
    # As in the comparison: forget the harness packages so that a later harness with the same
    # relative package path is compiled again. Native crates' outputs were deleted with the objects.
    for manifest in crate.rglob('Cargo.toml'):
        package = re.search(r'^\[package\][^\[]*?^name\s*=\s*"([^"]+)"', manifest.read_text(), re.M | re.S)
        for folder in target_dir.rglob(f'.fingerprint/{package[1]}-*') if package else ():
            shutil.rmtree(folder)
    return blobs, note


def run(target, limit, only=None):
    """Build the harnesses in plan order. A harness whose windows were all found already is skipped."""
    began, plan_rows, per_harness = time.time(), plan(target), assignments()
    OUT.mkdir(parents=True, exist_ok=True)
    found, names = set(), packets()
    for path in OUT.glob('*.json'):
        found |= {r['start'] for r in json.loads(path.read_text())['records']}
    for _, count, _, name in plan_rows:
        path = OUT / (slug(name) + '.json')
        left = [w for w in per_harness[name] if w[0] not in found]
        if path.exists() and (lambda d: d['note'] and not d.get('found_own'))(json.loads(path.read_text())):
            path.unlink()  # a build that failed and found nothing of its own is tried again
        if path.exists() or not left or (only and not name.startswith(tuple(only))):
            continue
        if time.time() - began > limit or (OUT.parent / 'STOP').exists():
            break
        wanted = {}
        for starts in per_harness.values():
            for start, _, ident in starts:
                if start not in found:
                    wanted.setdefault(ident, []).append(start)
        t0 = time.time()
        # A rematch build gets its own target directory, so its profile never meets the harness profile.
        # A native probe gets a new one, so that its C and C++ objects are compiled, not reused.
        native = name == ROCKSDB or 'native-libs-wave2-census' in name
        tail = variant(name)[1]
        folder = OUT.parent / ('target16' if tail == '16' else 'target-variant' if tail else
                               'target-native' if native else 'target')
        needed = checkout_needed(ROOT / variant(name)[0], names) if not name.startswith(('sysroot/', 'work/')) else []
        try:
            blobs, note = build(name, folder)
        except (OSError, subprocess.CalledProcessError) as error:
            blobs, note = [], f'{type(error).__name__}: {error}'[:160]
        # The box is shared: keep a target folder under CAP, at the cost of rebuilding dependencies.
        if native or (tail and tail != '16') or size_of(folder) > CAP:
            shutil.rmtree(folder, ignore_errors=True)
        rows = records(blobs, wanted, target)
        found |= rows.keys()
        own = sum(w[0] in rows for w in left)
        row = dict(harness=name, checked_out=needed, wanted=count, left=len(left), found_own=own, found=len(rows), objects=len(blobs),
                   note=note, seconds=round(time.time() - t0), records=[rows[s] for s in sorted(rows)])
        path.write_text(json.dumps(row) + '\n')
        print(json.dumps({k: v for k, v in row.items() if k != 'records'}), flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--plan', action='store_true')
    ap.add_argument('--run', action='store_true')
    ap.add_argument('--limit', type=float, default=float('inf'))
    ap.add_argument('--only', nargs='+', help='only harnesses whose name starts with one of these, such as sysroot/')
    args = ap.parse_args()
    target = unwind.load_target()
    OUT.mkdir(parents=True, exist_ok=True)
    if args.plan:
        rows = plan(target)
        print(len(rows), 'harnesses,', sum(r[1] for r in rows), 'windows,', sum(r[0] for r in rows), 'record bytes')
    if args.run:
        run(target, args.limit, args.only)


if __name__ == '__main__':
    main()
