"""Transport unwind sweep, third pass: packets with their own Python or shell builder, and linked probes (#3911, #11364).

The first pass compiles standalone files and Cargo harnesses, the second runs build.sh scripts that leave
relocatable objects. This pass runs the builders listed in RECIPES exactly as the owning packets call them, and also
reads linked probes: an executable linked with --emit-relocs keeps every .text relocation, so its functions bind to a
#115 window by the same rule (code equal outside relocation fields) and its FDE and LSDA are read from the image.

  verify.py                      recheck results.tsv against #115 without a compiler, plus negative controls
  verify.py --build --report     rebuild (needs rustc 1.95.0, offline cargo) and rewrite results
"""
import argparse
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import time
from bisect import bisect_left
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / 'research/work-items'
FIRST = ITEMS / 'RE-002-i11364-unwind-sweep-transport'
spec = importlib.util.spec_from_file_location('unwind_sweep_transport_first', FIRST / 'verify.py')
sweep = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sweep)
sweep.HERE = HERE
base, compare, unwind = sweep.base, sweep.compare, sweep.unwind
WORK = Path(os.environ.get('UNWIND_SWEEP_WORK', ROOT / 'work/unwind-sweep-transport-builders')).resolve()
base.WORK = WORK
Relocatable = unwind.Object
DEPENDENCY = {}


def transport_starts():
    """Every #115 code window of component transport: node code, and dependency code compiled for transport types."""
    rows = [w for w in sweep.byte_progress.load_registry(ROOT)['windows']
            if w.get('target', 'node115') == 'node115' and w.get('component') == 'transport']
    DEPENDENCY.update({w['start']: bool(w.get('dependency')) for w in rows})
    return set(DEPENDENCY)


def committed_prior(target):
    """The registry's ledgers, plus two sets of records that the registry does not import: the RE-006 transport packets
    and the functions whose FDE the elf-layout-data packets registered as equal data windows."""
    mine = str((HERE / 'results.tsv').relative_to(ROOT))
    prior = {va: rec['result'] for va, rec in
             sweep.unwind_registry.import_ledgers(target, ROOT, exclude=(mine,)).items()}
    for path in sorted(ITEMS.glob('RE-006-node115-transport*/results.tsv')):
        head, *rows = [line.split('\t') for line in path.read_text().splitlines()]
        prior.update({int(r[0], 16): 'equal' for r in rows if r[head.index('result')] == 'equal'})
    for path in sorted(ITEMS.glob('RE-002-i11364-elf-layout-data-*/records.tsv')):
        head, *rows = [line.split('\t') for line in path.read_text().splitlines()]
        if 'function' in head:
            prior.update({int(r[head.index('function')], 16): 'equal' for r in rows if r[0] == '.eh_frame'})
    return prior


sweep.transport_starts, sweep.committed_prior = transport_starts, committed_prior

JSON, LINES, LOCKS = 'RE-012-node115-report-json', 'RE-012-node115-report-lines', 'RE-012-node115-lz4-timing'
DEP = 'cargo +1.95.0 build --locked --offline --release'


def cargo(manifest='$p', options='', rustc=None):
    """The packet's own cargo command; -Csave-temps keeps the objects of the probe crate."""
    verb = 'build' if rustc is None else 'rustc'
    return (f'RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR=$o/t cargo +1.95.0 {verb} --locked --offline --release '
            f'--manifest-path {manifest}/Cargo.toml {options}' + (f' -- {rustc}' if rustc else ''))


def script(text):
    assert 'EOF' not in text.splitlines(), 'EOF line in script text'
    return "python3 -B - $p $o <<'EOF'\nimport subprocess, sys\nfrom pathlib import Path\n" \
           "packet, out = map(Path, sys.argv[1:])\n" + text + "EOF\n"


# The packet compiles in a temporary directory; keep its objects.
RUNTIME = script('''import contextlib
sys.path.insert(0, str(packet))
import verify
verify.tempfile.TemporaryDirectory = lambda **kw: contextlib.nullcontext(str(out))
verify.TARGET_WINDOWS = []
verify.rebuild_from_source(b'', {})
''')
# The reporter now imports three names from the module that the packet's driver replaces. Only the scratch copy changes.
DRIVER = script('''main = packet / 'src/main.rs'
text, mark = main.read_text(), '    use node115_tcp_frame_plan::'
source = Path('src/net-utils/src/tcp/listener.rs').read_text()
sleep = source[source.index('pub(crate) async fn sleep_seconds'):source.index('fn exhausted')]
names = ("""    pub const LZ4_STATS_WINDOW_SECS: f64 = 300.0;
    pub const TRAFFIC_RECORDER_WINDOW_SECS: f64 = 30.0;
    pub mod listener {
        use std::time::Duration;
""" + sleep + """    }
""")
if 'mod listener' not in text:
    root = '    black_box(enable_reports as *const ());'
    text = text.replace(root, root + ' black_box(tcp::asynchronous::tail_probe as *const ());')
    main.write_text(text.replace(mark, names + mark))
''')
# The three report writers. Only the scratch copy: the drop of Liner loses its inline attribute, so Liner::writer is
# not an export and is called directly, and the unit of the flush keeps the by-reference drop of io::Error.
REPORT_WRITERS = f"""w=$o/w/research/work-items; mkdir -p $w $o/w/src
cp -r $i/{LINES} $w/ && cp -r src/node115-base src/net-utils $o/w/src/
l=$o/w/src/node115-base/src
perl -0pi -e 's/ *#\\[inline\\]\\n( *fn drop\\()/$1/ or die' $l/liner.rs
echo '#[inline(never)] pub fn retain_drop() {{ std::hint::black_box(std::ptr::drop_in_place::<std::io::Error> as *const ()); }}' >> $l/record_writer.rs
python3 -B $w/{LINES}/build.py $o/locked $o/a.json $o/vectors
"""
# LLVM pads the last FDE of an object to eight bytes. One more function after the compared one takes that place.
TAIL = '#[inline(never)] pub fn tail_probe(x: u64) -> u64 { x }'
SAMPLE = script('''deps = out / 't/release/deps'
command = ['rustc', '+1.95.0', '--edition=2024', '-O', '--crate-type=lib', '--emit=obj',
           '-Cllvm-args=-disable-nounwind-inference', '-L', f'dependency={deps}']
for crate in ('parking_lot', 'tikv_jemallocator'):
    lib, = deps.glob('lib' + crate + '-*.rlib')
    command += ['--extern', f'{crate}={lib}']
source = packet.parent / 'RE-012-node115-lz4-timing/sampler-placement/sample.rs'
(out / 'sample.rs').write_text(source.read_text() + '\\nTAIL\\n')
subprocess.run(command + [str(out / 'sample.rs'), '-o', str(out / 'sample.o')], check=True)
'''.replace('TAIL', TAIL))
MODULE = 'module.build()'
# Shell recipes run from the repository root; $p is the packet, $i the work-items directory, $o an empty directory.
RECIPES = {
    'RE-006-i3911-transport-dec24-rw-action-factory': MODULE,
    'RE-012-node115-profiled-mutex-site-constructors': 'bash $p/build.sh $o',
    'RE-012-i3911-alert-writer': 'python3 -B $p/build.py $o',
    'RE-012-i3911-alert-save': 'python3 -B $p/build.py $o && bash $p/member.sh $o',
    # Only the scratch copy: src/node115-base/src/daily_liner.rs names two more modules than the packet re-exports.
    'RE-012-node115-json-framing': (
        f"sed -i 's/{{build_mode/{{latency_ema_projection, time_producer, build_mode/' "
        f'$i/{LINES}/stream.rs; RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR=$o/locked {DEP} --features raw-value '
        f'--manifest-path $i/{JSON}/Cargo.toml --message-format=json > $o/a.json && '
        f'python3 -B $i/{LINES}/build.py $o/locked $o/a.json $o/writers && python3 -B $p/build.py $o/a.json $o/exact\n'
        + REPORT_WRITERS),
    'RE-012-node115-rw-observers': (
        f'RUSTFLAGS=-Csave-temps CARGO_TARGET_DIR=$o/dep {DEP} --manifest-path $i/{LOCKS}/Cargo.toml '
        '--message-format=json > $o/a.json && python3 -B $p/build.py $o/a.json $o/exact'),
    # Only the scratch copy: the cadence type is no longer in the module that the packet re-exports.
    'RE-012-node115-timed-acquire': (
        "sed -i 's/{Cadence, sample_one_in}/sample_one_in/' $p/src/lib.rs; "
        'export RUSTFLAGS="-Csave-temps --remap-path-prefix=src/../../../../src/net-utils=net_utils"; '
        f'for n in 15 3; do CARGO_TARGET_DIR=$o/$n {DEP} --manifest-path $p/Cargo.toml --bin ip-admission '
        '--config profile.release.package.ip-admission.codegen-units=$n; done'),
    'RE-012-node115-registry-keys': (
        DRIVER + 'f=src/net-utils/src/tcp/asynchronous.rs; cp $f $o/; trap "cp $o/asynchronous.rs $f" EXIT; '
        f"echo '{TAIL}' >> $f; " 'export CARGO_TARGET_DIR=$o/t RUSTFLAGS=-Csave-temps; '
        'cargo +1.95.0 rustc --manifest-path $p/Cargo.toml --release --offline --locked -- '
        '-Cllvm-args=-inline-threshold=205 -Cllvm-args=-inlinehint-threshold=205\n' + SAMPLE),
    'RE-012-node115-transport-evm-decode': cargo(),
    'RE-012-i3911-rwlock-delay-entry': (
        f"cp -r $p $o/p; echo '{TAIL}' >> $o/p/src/lib.rs; " + cargo('$o/p')),
    'RE-012-node115-tcp-stream-polls': cargo(options='--bins'),
    'RE-005-node115-transport-runtime-logic-byte-matches': RUNTIME,
    'RE-009-node115-storage-abci-debug-byte-matches': (
        'cd $o && rustc +1.95.0 --edition=2021 --crate-name storage_abci_dbg -Copt-level=3 -Coverflow-checks=yes '
        '-Clto=thin -Csave-temps "$OLDPWD/$p/main.rs"'),
}
# These packets no longer give the code with the present src/net-utils. They are built in a scratch copy of a revision
# whose src/net-utils still does.
OLD, LATER = '64667fec4e', '3d091625b2'
SOURCE = {
    'RE-012-i3911-alert-writer': LATER,
    'RE-012-i3911-alert-save': LATER,
    'RE-012-node115-json-framing': OLD,
    'RE-012-node115-timed-acquire': OLD,
    'RE-012-node115-registry-keys': OLD,
    'RE-012-node115-transport-evm-decode': OLD,
}


class Linked:
    """Functions of an executable linked with --emit-relocs, with the interface of unwind.Object."""

    def __init__(self, data):
        self.image = unwind.Image(data)
        self.data, secs = data, self.image.secs
        self.text = secs['.text']
        s = secs['.rela.text']
        rows = {}
        for at, info, add in struct.iter_unpack('<QQq', data[s['offset']:s['offset'] + s['size']]):
            if info & 0xffffffff:
                unwind.require(at not in rows, f'duplicate relocation for field at {at:#x}')
                rows[at] = (info & 0xffffffff, info >> 32, add)
        self.order = sorted(rows)
        self.rows = rows

    def relocations(self, _):
        return self.rows

    def functions(self):
        s, t = self.image.secs['.symtab'], self.image.secs['.strtab']
        found = {}
        lo, hi = self.text['address'], self.text['address'] + self.text['size']
        for pos in range(s['offset'], s['offset'] + s['size'], 24):
            name, info, _, _, value, size = struct.unpack_from('<IBBHQQ', self.data, pos)
            if info & 15 == 2 and size and lo <= value and value + size <= hi:
                end = self.data.index(b'\0', t['offset'] + name)
                found.setdefault((value, size), []).append(self.data[t['offset'] + name:end].decode())
        for (value, size), names in sorted(found.items()):
            yield names, 0, value, size

    def body(self, _, offset, size):
        fields = []
        for at in self.order[bisect_left(self.order, offset):bisect_left(self.order, offset + size)]:
            kind = self.rows[at][0]
            before, after = unwind.RELAXABLE.get(kind, (0, 0))
            start = max(at - offset - before, 0)
            fields.append((start, at - offset + (8 if kind in unwind.WIDE else 4) + after - start))
        return self.image.body(offset, size), tuple(sorted(fields))

    def relaxed(self, _, offset, body, target):
        """The probe is linked, so the bytes around a relaxable field are final and must be equal."""
        for at in self.order[bisect_left(self.order, offset):bisect_left(self.order, offset + len(body))]:
            kind = self.rows[at][0]
            if kind in unwind.RELAXABLE:
                before, after = unwind.RELAXABLE[kind]
                at -= offset
                kept = set(range(max(at - before, 0), min(at + 4 + after, len(body)))) - set(range(at, at + 4))
                kept -= set(range(at + 8, at + 12)) if kind == 19 else set()
                if any(body[i] != target[i] for i in kept):
                    return False
        return True

    def frame(self, _, offset):
        return self.image.frame(offset) if offset in self.image.fdes else None


def reader(blob):
    return Relocatable(blob) if struct.unpack_from('<H', blob, 16)[0] == 1 else Linked(blob)


def linked(folder):
    """Executables below a directory that keep .symtab and the .text relocations; hard links and copies once."""
    seen = set()
    for path in sorted(folder.rglob('*')):
        if path.is_symlink() or not path.is_file() or path.suffix in ('.o', '.rlib', '.so', '.rmeta', '.bc'):
            continue
        blob = path.read_bytes()
        if blob[:4] != b'\x7fELF' or struct.unpack_from('<HH', blob, 16) not in ((2, 62), (3, 62)):
            continue
        names = {s['name'] for s in unwind.sections(blob)}
        mark = hashlib.sha256(blob).digest()
        if {'.symtab', '.rela.text', '.eh_frame'} <= names and mark not in seen:
            seen.add(mark)
            yield blob


def names(revision):
    out = subprocess.run(['git', 'ls-tree', '--name-only', revision, 'research/work-items/'], cwd=ROOT, check=True,
                         capture_output=True, text=True).stdout.split()
    return {n for n in out if '/RE-012-' in n or Path(n).name in SOURCE}


def tree(revision):
    """A scratch copy of src/, tools/ and the RE-012 packets of a revision, plus the RE-012 packets added since."""
    top = WORK / ('tree-' + revision)
    if not (top / 'research').exists():
        shutil.rmtree(top, ignore_errors=True)
        top.mkdir(parents=True)
        old = names(revision)
        for rev, paths in ((revision, ['src', 'tools', *sorted(old)]), ('HEAD', sorted(names('HEAD') - old))):
            tar = subprocess.Popen(['git', 'archive', rev, *paths], cwd=ROOT, stdout=subprocess.PIPE,
                                   env=dict(os.environ, GIT_LFS_SKIP_SMUDGE='1'))
            subprocess.run(['tar', '-x', '-C', top], stdin=tar.stdout, check=True)
            unwind.require(tar.wait() == 0, f'git archive {rev}')
    return top


def run_recipe(name, recipe, out):
    root = ROOT
    if name in SOURCE:  # some of the lock files predate that revision's path dependencies
        root, recipe = tree(SOURCE[name]), recipe.replace('--locked ', '')
    packet = root / 'research/work-items' / name
    if recipe.startswith('module.'):
        # A fresh interpreter: the packets import helper modules under clashing names.
        code = (f'import importlib.util, os, sys\nfrom pathlib import Path\n'
                f'out = Path({str(out)!r}); packet = Path({str(packet)!r}); sys.path.insert(0, str(packet))\n'
                f's = importlib.util.spec_from_file_location("builder", packet / "verify.py")\n'
                'module = importlib.util.module_from_spec(s); s.loader.exec_module(module)\n'
                f'got = {recipe}\n'
                'blobs = got if isinstance(got, list) else []\n'
                '[(out / f"object-{n}.o").write_bytes(b) for n, b in enumerate(blobs) if isinstance(b, bytes)]\n')
        command = [sys.executable, '-B', '-c', code]
    else:
        command = ['bash', '-euc', recipe]
    env = dict(os.environ, p=str(packet.relative_to(root)), i='research/work-items', o=str(out), CARGO_INCREMENTAL='0')
    r = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True)
    if r.returncode:
        lines = [l for l in r.stderr.splitlines() if l.startswith('error')] or r.stderr.strip().splitlines() or ['']
        raise RuntimeError(f'exit {r.returncode}: {(lines[0] if lines[0].startswith("error") else lines[-1])}')


def build(ledger, names, keep):
    for name in names:
        out = WORK / 'build' / name
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        began, note = time.time(), 'ok'
        try:
            run_recipe(name, RECIPES[name], out)
        except Exception as e:  # keep what the builder left; the note records the failure
            note = f'{type(e).__name__}: {e}'.replace(str(ROOT) + '/', '')[:200]
        objs = list(compare.objects(out))
        exes = list(linked(out))
        same, compare.SAME = compare.SAME, ('equal',)
        unwind.Object = reader
        try:
            res = ledger.add_objects('research/work-items/' + name, objs + exes, note, time.time() - began)
        finally:
            compare.SAME, unwind.Object = same, Relocatable
        print(name, len(objs), 'objects', len(exes), 'linked', json.dumps(res), flush=True)
        ledger.save()
        if not keep:
            shutil.rmtree(out, ignore_errors=True)


def coverage(target):
    before = committed_prior(target)
    mine = {int(r[0], 16): r[3] for r in map(lambda l: l.split('\t'), (HERE / 'results.tsv').read_text().splitlines()[1:])}
    after = {**before, **{a: v for a, v in mine.items() if before.get(a) != 'equal'}}
    for dependency in (False, True):
        starts = sorted(a for a in transport_starts() if DEPENDENCY[a] == dependency)
        print('dependency code' if dependency else 'node code', len(starts), 'windows')
        for label, held in (('before', before), ('after', after)):
            count = {v: sum(held.get(a) == v for a in starts) for v in sweep.RANK}
            print(f'  {label}: equal {count["equal"]}, padding {count["padding"]}, '
                  f'none {sum(a not in held for a in starts)}')
        print('  open:', ' '.join(hex(a) for a in starts if after.get(a) != 'equal'))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--build', action='store_true')
    ap.add_argument('--report', action='store_true')
    ap.add_argument('--keep', action='store_true')
    ap.add_argument('--only', nargs='*')
    ap.add_argument('--merge', type=Path, nargs='*', default=[], help='scratch directories of builds that ran apart')
    ap.add_argument('--coverage', action='store_true', help='transport windows by best unwind verdict, before and after')
    args = ap.parse_args()
    target = unwind.load_target()
    if args.build or args.report:
        transport = sweep.transport_starts()
        prior = sweep.committed_prior(target)
        owners = sweep.upstream_owners(base.window_owners())
        ledger = base.make_filtered_ledger(target, prior)
        if args.build:
            build(ledger, args.only or list(RECIPES), args.keep)
        for folder in args.merge:
            ledger.merge(folder / 'ledger.pickle')
            other = folder / 'ledger.disagreements'
            if other.exists():
                with ledger.path.with_suffix('.disagreements').open('a') as f:
                    f.write(other.read_text())
        if args.report:
            out = sweep.report(ledger, target, prior, owners, transport)
            print('REPORT:', json.dumps(out['totals'], indent=1), flush=True)
        return
    if args.coverage:
        coverage(target)
        return
    rows, dropped, totals = sweep.check(target)
    print(f'{rows} windows rechecked against #115 ({dropped} no longer registered transport)')
    print(json.dumps(totals, indent=1))
    first = [r for r in (HERE / 'results.tsv').read_text().splitlines()[1:]
             if DEPENDENCY.get(int(r.split('\t')[0], 16)) is False]
    print(f'{len(first)} windows are node code, {rows - len(first)} dependency code')
    ctrl = sweep.controls(target)
    for name, outcome in ctrl:
        print(f'control: {name}: {outcome}')
    unwind.require(all(o == 'rejected' for _, o in ctrl), 'a negative control was accepted')


if __name__ == '__main__':
    main()
