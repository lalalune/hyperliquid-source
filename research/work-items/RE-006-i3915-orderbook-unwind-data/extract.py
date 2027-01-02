#!/usr/bin/env python3
"""RE-006 #3915: compiled unwind records of order book windows that have no unwind data window yet.

The builds are those of the packets that registered the code. Each packet's own commands run through
RE-002-i11364-unwind-sweep-w3/sweep.py (throwaway overlay, no network, node not executable) with a stand-in for
rustc that keeps every object; a packet with a Cargo harness is also built by cargo directly. The matcher is that of
RE-002-node115-unwind-data-windows/extract.py: a compiled function counts for a window when its record has the
window's hash, its size is the window's, and its code is equal outside relocation fields with at least 8 bytes
outside them. The node is only parsed.

  extract.py plan                       targets.json: wanted functions and the packets that hold their source
  extract.py commands PACKET... [--limit SECONDS] [--tail]
                                        --tail: also with one more function at the end of the crate (rustc_tail.py)
  extract.py crates DIRECTORY...
  extract.py missing                    wanted functions without a record

Records go to work/i3915-unwind-data/extract/, one JSON per build.
"""
import collections
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
ITEMS = ROOT / 'research/work-items'
OUT = ROOT / 'work/i3915-unwind-data'
sys.dont_write_bytecode = True
sys.path[:0] = [str(ITEMS / 'RE-002-i11364-unwind-sweep-w3'), str(ROOT / 'tools'), str(ROOT / 'tests')]
import sweep  # noqa: E402


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


EXTRACT = module('unwind_extract', ITEMS / 'RE-002-node115-unwind-data-windows/extract.py')
compare, unwind, w1 = sweep.compare, sweep.unwind, sweep.w1
WEAK = compare.WEAK


def packet_of(path):
    found = re.match(r'research/work-items/([^/]+)/', path or '')
    return found[1] if found else None


def plan():
    """Order book windows equal outside relocations whose FDE or table is in no data window, and their packets."""
    from byte_progress import load_registry
    from replaced_rows import ReplacedRows
    data = module('unwind_register', ITEMS / 'RE-002-node115-unwind-data-windows/register.py')
    data.SHARDS = {k: f'research/data-windows/orderbook-unwind-{v}.json' for k, v in
                   (('.eh_frame', 'eh-frame'), ('.gcc_except_table', 'gcc-except-table'))}
    taken, target = data.other_data_windows(), unwind.load_target()
    registry = load_registry(ROOT)
    chain, rows = ReplacedRows(ROOT, registry).chain, {}
    for w in registry['windows']:
        if w['target'] != 'node115' or w['component'] != 'orderbook' or w.get('dependency'):
            continue
        fde = target.fdes.get(w['start'])
        if not fde or fde['end'] != w['end'] or w.get('comparison_mode') == 'extent-mismatch':
            continue
        need = [s for s, at in (('.eh_frame', fde['fde']), ('.gcc_except_table', fde['lsda']))
                if at is not None and not data.overlaps(taken, at, at + 4)]
        if not need:
            continue
        packets = []
        try:
            for row in chain(w):
                for path in (row.get('evidence'), (row.get('source') or {}).get('path')):
                    if packet_of(path) and packet_of(path) not in packets:
                        packets.append(packet_of(path))
        except AssertionError as error:
            print(hex(w['start']), error)
        rows[hex(w['start'])] = dict(size=w['end'] - w['start'], need=need, packets=packets)
    (OUT / 'targets.json').write_text(json.dumps(rows, indent=0) + '\n')
    count = collections.Counter(r['packets'][-1] for r in rows.values())
    print(len(rows), 'windows', len(count), 'packets')
    for name, n in count.most_common():
        print(n, name)


class Keeper:
    """What sweep.replay and build_crate_once need of a ledger: every object is searched for wanted records."""

    def __init__(self, target):
        self.target, self.wanted, self.harnesses = target, collections.defaultdict(list), []
        (OUT / 'extract').mkdir(parents=True, exist_ok=True)
        have = {r['start'] for p in sorted((OUT / 'extract').glob('*.json')) for r in json.loads(p.read_text())['records']}
        for start in (int(s, 16) for s in json.loads((OUT / 'targets.json').read_text())):
            if start not in have:
                self.wanted[compare.digest(target.frame(start))].append(start)

    def add_objects(self, name, blobs, note='', seconds=0):
        good = []
        for blob in blobs:
            try:
                unwind.Object(blob)
                good.append(blob)
            except (ValueError, struct.error):
                pass
        same = EXTRACT.unwind.same_code
        EXTRACT.unwind.same_code = lambda body, masks, code: (
            len(body) - sum(width for _, width in masks) >= WEAK and same(body, masks, code))
        try:
            rows = EXTRACT.records(good, self.wanted, self.target)
        finally:
            EXTRACT.unwind.same_code = same
        self.differing(good, rows)
        if rows:
            name += ', trailing function' if TAIL else ''
            path = OUT / 'extract' / (EXTRACT.slug(name)[:200] + '.json')
            old = json.loads(path.read_text())['records'] if path.exists() else []
            path.write_text(json.dumps(dict(harness=name, records=old + [rows[s] for s in sorted(rows)])) + '\n')
            for ident in {r['record'] for r in rows.values()}:
                self.wanted[ident] = [s for s in self.wanted[ident] if s not in rows]
        print(f'kept {len(rows)} from {len(good)} objects, {seconds:.0f} s, {note[:200]!r}: {name}', flush=True)
        self.harnesses.append(dict(name=name))


    def differing(self, blobs, rows):
        """Names wanted functions whose code is equal here but whose record is not."""
        sizes, seen = collections.defaultdict(list), set()
        for start in (s for group in self.wanted.values() for s in group if s not in rows):
            sizes[self.target.fdes[start]['end'] - start].append(start)
        for blob in blobs:
            obj = unwind.Object(blob)
            for names, shndx, offset, size in obj.functions():
                for start in sizes.get(size, ()):
                    body, masks = obj.body(shndx, offset, size)
                    if size - sum(w for _, w in masks) < WEAK or not unwind.same_code(body, masks, self.target.body(start, size)):
                        continue
                    frame = obj.frame(shndx, offset)
                    cause = unwind.cause(frame, self.target.frame(start)) if frame else 'no FDE'
                    if (start, cause) not in seen:
                        seen.add((start, cause))
                        print(f'  {start:#x}: code equal, record {cause}: {names[0]}', flush=True)


def commands(packet):
    """The packet's README commands, plus a rebuild if its verify.py has one that the README leaves out."""
    folder = ITEMS / packet
    text = BASE(packet) if (folder / 'README.md').is_file() else ''
    path = f'research/work-items/{packet}/verify.py'
    if '--rebuild' not in text and (ROOT / path).is_file() and '--rebuild' in (ROOT / path).read_text():
        text += f'python3 -B {path} --rebuild\n'
    return 'set +e\n' + text


def run(words, **options):
    """A mount that cannot be made read-only may stay only if this user cannot write there anyway (docker's volumes)."""
    if words[0] == 'unshare' and 'mount -o remount' in words[-1]:
        shim = Path(options['env']['RUSTC_WRAPPER'])
        if TAIL:
            shutil.copy(shim, shim.with_name('shim.py'))
            shutil.copy(HERE / 'rustc_tail.py', shim)
            shim.chmod(0o755)
            options['env']['SWEEP_SHIM'] = str(shim.with_name('shim.py'))
        words = [*words[:-1], words[-1].replace('remount,bind,ro $dir ;;', 'remount,bind,ro $dir || test ! -w $dir ;;')]
    return RUN(words, **options)


TAIL = '--tail' in sys.argv
BASE, RUN = sweep.commands, sweep.subprocess.run
sweep.commands, sweep.subprocess.run = commands, run


def main():
    if len(sys.argv) < 2 or sys.argv[1] not in ('plan', 'commands', 'crates', 'missing'):
        sys.exit(__doc__)
    OUT.mkdir(parents=True, exist_ok=True)
    if sys.argv[1] == 'plan':
        return plan()
    kind, args, limit = sys.argv[1], [a for a in sys.argv[2:] if a != '--tail'], 420
    if '--limit' in args:
        at = args.index('--limit')
        limit = int(args[at + 1])
        del args[at:at + 2]
    keeper = Keeper(unwind.load_target())
    if kind == 'missing':
        rows = json.loads((OUT / 'targets.json').read_text())
        for start in sorted(s for group in keeper.wanted.values() for s in group):
            print(hex(start), rows[hex(start)]['size'], ' '.join(rows[hex(start)]['packets']))
        return None
    os.environ.update(CARGO_NET_OFFLINE='true', CARGO_INCREMENTAL='0')
    cargo = compare.cargo
    compare.cargo = lambda folder, env, *words: 'offline' if words[0] == 'fetch' else cargo(folder, env, *words)
    w1.WORK = OUT / f'{kind}-{os.getpid()}'
    w1.WORK.mkdir()
    for name in args:
        try:
            sweep.replay(keeper, name, w1.WORK, limit) if kind == 'commands' else sweep.crate(keeper, name)
        except (OSError, ValueError, sweep.subprocess.CalledProcessError) as error:
            print(f'failed: {name}: {error}', flush=True)
    if 'KEEP' in os.environ:
        return None
    sweep.subprocess.run(['unshare', '-r', 'rm', '-rf', str(w1.WORK)], check=True)


if __name__ == '__main__':
    main()
