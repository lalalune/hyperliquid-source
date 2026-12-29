"""RE-002 #11364: unwind records of compared node #115 functions against freshly compiled objects.

  compare.py --header            derive .eh_frame_hdr and the .eh_frame layout from the FDEs
  compare.py --check             recheck results.tsv against the node and the registry (no compiler)
  compare.py --build DIR...      compile harness crates and add their results to the ledger
  compare.py --rustc LIST        compile the single-file probes named in LIST the same way
  compare.py --sysroot           add the precompiled rustc 1.95.0 sysroot objects
  compare.py --objects NAME DIR  add the objects below DIR
  compare.py --report            write harnesses.tsv, symbols.tsv, results.tsv and summary.json

A window is bound to a compiled function when the complete code is equal outside the relocation
fields of that function, the same rule the registry applies. Only windows that the registry lists
as compared over a complete FDE take part. The node is parsed, never executed, and no compiled
harness is run.
"""
import argparse
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import pickle
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402

TRIPLE = 'x86_64-unknown-linux-gnu'
CARGO, RUSTC = os.environ.get('CARGO_PROXY', 'cargo'), os.environ.get('RUSTC_PROXY', 'rustc')
WORK = ROOT / 'work/unwind-comparison'
# On Linux, C and C++ code is compiled by the build scripts and its objects are compared too. Elsewhere the
# allocator's build script cannot run, and no Rust object depends on it, so cargo gets an empty library.
# The linker step is skipped in both cases; on Linux through RUSTFLAGS, which do not reach the build
# scripts, because the target is also the host there.
LINUX = sys.platform.startswith('linux')
CONFIG = [] if LINUX else [f'target.{TRIPLE}.linker="/usr/bin/true"', f'target.{TRIPLE}.jemalloc.rustc-link-lib=[]',
                           f'target.{TRIPLE}.jemalloc.rustc-cfg=["prefixed"]']
FLAGS = '-C save-temps --cap-lints allow' + (' -C linker=/usr/bin/true' if LINUX else '')
PRIOR = ('RE-005-node115-bincode-fork-unwind-records', 'RE-005-node115-bincode-fork-container-unwind-records',
         'RE-005-node115-serialization-unwind-wave1', 'RE-005-node115-serialization-unwind-wave2',
         'RE-005-node115-serialization-unwind-wave3', 'RE-007-node115-dex-registry-cgu-unwind-identity',
         'RE-015-node115-constants-cgu-unwind-identity')
SAME = ('equal', 'padding')
WEAK = 8  # A body with fewer bytes outside relocation fields does not identify a function.


def digest(frame):
    """Identity of one record over the compared fields."""
    key = repr([frame[f] for f in unwind.FIELDS]).encode()
    return hashlib.sha256(key).hexdigest()[:16]


def registry_windows(target):
    """Start to raw-equality of every compared window that spans one complete FDE."""
    rows = json.loads((ROOT / 'research/catalogue/byte-coverage.json').read_bytes())['windows']
    out = {}
    for w in rows:
        fde = target.fdes.get(w['start'])
        if w['relocation_qualified'] and fde and fde['end'] == w['end']:
            out[w['start']] = out.get(w['start'], False) or w['raw_equal']
    return out


class Ledger:
    """Per window: distinct compiled records seen, with the first harness and symbol of each."""

    def __init__(self, target, path=WORK / 'ledger.pickle'):
        self.target, self.path = target, path
        self.windows = registry_windows(target)
        self.sizes = defaultdict(list)
        for start in self.windows:
            fde = target.fdes[start]
            self.sizes[fde['end'] - start].append(start)
        self.rows, self.harnesses, self.seen = {}, [], set()
        if path.exists():
            self.rows, self.harnesses, self.seen = pickle.loads(path.read_bytes())

    def save(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temp = self.path.with_suffix('.tmp')
        temp.write_bytes(pickle.dumps((self.rows, self.harnesses, self.seen)))
        temp.replace(self.path)

    @lru_cache(maxsize=200000)
    def masked(self, size, fields):
        out = defaultdict(list)
        for start in self.sizes[size]:
            out[blank(self.target.body(start, size), fields)].append(start)
        return out

    def add_objects(self, name, blobs, note='', seconds=0):
        before, equal_before = len(self.rows), self.equal()
        functions = bound = 0
        for blob in blobs:
            obj = unwind.Object(blob)
            for names, shndx, offset, size in obj.functions():
                if size not in self.sizes:
                    continue
                functions += 1
                body, fields = obj.body(shndx, offset, size)
                key = blank(body, fields)
                starts = self.masked(size, fields).get(key)
                if starts and any(kind in unwind.RELAXABLE and offset <= at < offset + size
                                  for at, (kind, _, _) in obj.relocations(shndx).items()):
                    starts = [a for a in starts if obj.relaxed(shndx, offset, body, self.target.body(a, size))]
                if not starts:
                    continue
                bound += 1
                frame = obj.frame(shndx, offset)
                ident = digest(frame) if frame else 'none'
                mark = hashlib.sha256(key + repr(fields).encode() + ident.encode()).digest()[:12]
                if mark in self.seen:
                    continue
                self.seen.add(mark)
                literal = size - sum(width for _, width in fields)
                for start in starts:
                    row = self.rows.setdefault(start, {})
                    if ident not in row:
                        why = unwind.cause(frame, self.target.frame(start)) if frame else 'compiled-has-no-fde'
                        if why not in SAME:
                            self.note(start, why, name, names[0], frame)
                        row[ident] = (why, len(self.harnesses), names[0], literal)
        self.harnesses.append(dict(name=name, functions=functions, bound=bound, new_windows=len(self.rows) - before,
                                   new_equal=self.equal() - equal_before, seconds=round(seconds), note=note))
        return self.harnesses[-1]

    def note(self, start, why, harness, symbol, frame):
        """Keep the compiled record of a disagreement; the ledger has only its hash."""
        row = dict(start=f'{start:x}', result=why, harness=harness, symbol=symbol, record=frame and digest(frame))
        if frame:
            row.update(cfa=frame['cfa'].hex(), lsda=(frame['lsda'] or b'').hex(), sites=frame['sites'])
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.with_suffix('.disagreements').open('a') as out:
            out.write(json.dumps(row) + '\n')

    def merge(self, path):
        """Add the rows of another ledger, for builds that ran elsewhere."""
        rows, harnesses, seen = pickle.loads(Path(path).read_bytes())
        shift, done = len(self.harnesses), {h['name'] for h in self.harnesses}
        for start, row in rows.items():
            mine = self.rows.setdefault(start, {})
            for ident, (why, harness, symbol, literal) in row.items():
                mine.setdefault(ident, (why, harness + shift, symbol, literal))
        self.harnesses += harnesses
        self.seen |= seen
        return len(harnesses), done & {h['name'] for h in harnesses}

    def equal(self):
        return sum(any(v[0] == 'equal' for v in row.values()) for row in self.rows.values())


def blank(body, fields):
    out = bytearray(body)
    for at, width in fields:
        out[at:at + width] = bytes(width)
    return bytes(out)


def archive(path):
    """ELF relocatable members of a System V archive."""
    data, pos = path.read_bytes(), 8
    unwind.require(data[:8] == b'!<arch>\n', 'archive header')
    while pos < len(data):
        size = int(data[pos + 48:pos + 58])
        blob = data[pos + 60:pos + 60 + size]
        if blob[:4] == b'\x7fELF' and any(True for _ in unwind.Object(blob).functions()):
            yield blob
        pos += 60 + size + size % 2


def objects(folder):
    """Compiled objects below a target directory. Build scripts and macros are Mach-O on a Mac host."""
    for path in sorted(folder.rglob('*.o')):
        blob = path.read_bytes()
        if blob[:4] == b'\x7fELF' and struct.unpack_from('<HH', blob, 16) == (1, 62):
            yield blob


def stubs():
    """Build scripts ask for a C compiler. These stand-ins write empty outputs; no C object is read here."""
    folder = WORK / 'stubs'
    folder.mkdir(parents=True, exist_ok=True)
    for name, text in (('cc', 'for a in "$@"; do [ "$p" = -o ] && : > "$a"; p=$a; done'),
                       ('ar', 'for a in "$@"; do case "$a" in *.a) printf "!<arch>\\n" > "$a";; esac; done')):
        path = folder / name
        path.write_text(f'#!/bin/sh\n{text}\nexit 0\n', encoding="utf-8")
        path.chmod(0o755)
    suffix = TRIPLE.replace('-', '_')
    return {f'CC_{suffix}': str(folder / 'cc'), f'CXX_{suffix}': str(folder / 'cc'), f'AR_{suffix}': str(folder / 'ar')}


def cargo(crate, env, *words):
    """Run cargo in a harness without network access; return the first error line, or ''."""
    command = ['nice', CARGO, '+1.95.0', *(w for item in CONFIG for w in ('--config', item)), *words]
    try:
        run = subprocess.run(command, cwd=crate, env=dict(env, CARGO_NET_OFFLINE='true'), capture_output=True, text=True, timeout=1200)
    except subprocess.TimeoutExpired:
        return 'timeout'
    lines = [line.strip() for line in run.stderr.splitlines()]
    errors = [line for line in lines if line.startswith('error') or 'panicked' in line]
    return '' if run.returncode == 0 else (errors or ['failed'])[0].replace(str(ROOT) + '/', '')[:160]


def absent(note):
    """Name a build error that comes from a package outside the local cache. Nothing is downloaded."""
    words = ('no matching package', 'failed to download', 'failed to get', 'failed to load source', 'unable to update')
    return f'not on the boxes: {note}'[:200] if any(word in note for word in words) else note


def build(ledger, crate, jobs, after=None):
    """One release build of a harness crate with its own profile; the objects are read, then removed.

    after(folder, name, note) can read the same objects for another purpose before that.
    """
    out = WORK / 'target'
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), RUSTFLAGS=FLAGS, **({} if LINUX else stubs()))
    words = ('build', f'-j{jobs}', '--release', '--offline', '--locked', '--target', TRIPLE)
    began, name = time.time(), str(crate.resolve().relative_to(ROOT))
    note = cargo(crate, env, *words)
    if 'no matching package' in note or 'failed to' in note or 'unable to' in note:
        cargo(crate, env, 'fetch', '--offline', '--locked')  # Unpacks cached archives; downloads nothing.
        note = absent(cargo(crate, env, *words))
    result = ledger.add_objects(name, list(objects(out / TRIPLE)), note, time.time() - began)
    if after:
        after(out / TRIPLE, name, note)
    for pattern in ('*.o', '*.bc'):
        for path in (out / TRIPLE).rglob(pattern):
            path.unlink()
    # Cargo names crates inside a workspace by relative path, so two harnesses can share a name in
    # this target directory. Forget them after each build; only outside crates are reused.
    for manifest in crate.rglob('Cargo.toml'):
        package = re.search(r'^\[package\][^\[]*?^name\s*=\s*"([^"]+)"', manifest.read_text(encoding="utf-8"), re.M | re.S)
        for folder in out.rglob(f'.fingerprint/{package[1]}-*') if package else ():
            shutil.rmtree(folder)
    return result


def compile_file(path, out, edition='2021'):
    """One source file without crates, with the options the packets use for such probes."""
    source = path.read_text(errors='replace', encoding="utf-8")
    kind = 'bin' if re.search(r'^\s*(pub )?fn main\(', source, re.M) else 'rlib'
    command = ['nice', RUSTC, '+1.95.0', f'--edition={edition}', f'--crate-type={kind}', '--crate-name=probe',
               '-Copt-level=3', '-Coverflow-checks=yes', '--cap-lints=allow', '--target', TRIPLE, '--emit=obj',
               '-o', str(out), str(path)]
    try:
        run = subprocess.run(command, capture_output=True, text=True, timeout=600, cwd=ROOT)
    except subprocess.TimeoutExpired:
        return None, 'timeout'
    if run.returncode:
        if 'only allowed in Rust 2024' in run.stderr and edition != '2024':
            return compile_file(path, out, '2024')
        errors = [line for line in run.stderr.splitlines() if line.startswith('error')]
        return None, (errors or ['failed'])[0].replace(str(ROOT) + '/', '')[:160]
    return out.read_bytes(), ''


def rustc(ledger, files, jobs):
    with tempfile.TemporaryDirectory(dir=WORK) as folder, ThreadPoolExecutor(jobs) as pool:
        tasks = [(f, pool.submit(compile_file, f, Path(folder) / f'{i}.o')) for i, f in enumerate(files)]
        for path, task in tasks:
            blob, note = task.result()
            yield ledger.add_objects(str(path.resolve().relative_to(ROOT)), [blob] if blob else [], note)


def sysroot(ledger):
    base = subprocess.run([RUSTC, '+1.95.0', '--print', 'sysroot'], capture_output=True, text=True, check=True)
    for path in sorted((Path(base.stdout.strip()) / 'lib/rustlib' / TRIPLE / 'lib').glob('*.rlib')):
        yield ledger.add_objects('sysroot/' + path.name.rsplit('-', 1)[0] + '.rlib', archive(path))


def padding_rule():
    """(objects, FDEs, padded FDEs that are last in their object, other padded FDEs) of the sysroot."""
    base = subprocess.run([RUSTC, '+1.95.0', '--print', 'sysroot'], capture_output=True, text=True, check=True)
    count = [0] * 4
    for path in sorted((Path(base.stdout.strip()) / 'lib/rustlib' / TRIPLE / 'lib').glob('*.rlib')):
        for blob in archive(path):
            obj = unwind.Object(blob)
            frames = [obj.frame(*place) for place in obj.frame_places()]
            padded = [unwind.trimmed(f['cfa']) != f['cfa'] for f in frames]
            for i, value in enumerate((1, len(frames), sum(padded[-1:]), sum(padded[:-1]))):
                count[i] += value
    return dict(zip(('objects', 'fdes', 'padded_last', 'padded_elsewhere'), count))


def header(target):
    """Derive .eh_frame_hdr from the FDEs alone, and the layout rules of .eh_frame."""
    frame, hdr = target.secs['.eh_frame'], target.secs['.eh_frame_hdr']
    va = hdr['address']
    rows = sorted((f['start'], f['fde']) for f in target.fdes.values())
    blob = struct.pack('<4Bi', 1, 0x1b, 0x03, 0x3b, frame['address'] - (va + 4)) + struct.pack('<I', len(rows))
    blob += b''.join(struct.pack('<ii', start - va, fde - va) for start, fde in rows)
    want = target.data[hdr['offset']:hdr['offset'] + hdr['size']]
    data, pos, end = target.data, frame['offset'], frame['offset'] + frame['size']
    owner, order = None, []
    while struct.unpack_from('<I', data, pos)[0]:
        length, back = struct.unpack_from('<II', data, pos)
        here = frame['address'] + pos - frame['offset']
        cie = here if not back else here + 4 - back
        if cie != owner:
            owner = cie
            order.append(cie)
        pos += 4 + length
    extra = sum(unwind.trimmed(f['cfa']) != f['cfa'] for f in map(target.frame, target.fdes))
    unwind.require(pos + 4 == end and len(order) == len(target.cies), 'one run of FDEs per CIE')
    return dict(derived_bytes=len(blob), section_bytes=hdr['size'], equal=blob == want,
                unequal_positions=sum(a != b for a, b in zip(blob, want)) + abs(len(blob) - len(want)),
                sha256=hashlib.sha256(blob).hexdigest(), entries=len(rows),
                eh_frame_cie_runs=len(order), fdes_padded_as_last_of_an_object=extra)


def record_bytes(target, start):
    """Sizes of the FDE record and of the exception table without alignment."""
    frame = target.frame(start)
    return 16 + len(frame['cfa']), len(frame['lsda'] or b'')


def verdict(row):
    """The best result any compiled candidate reaches, else the cause seen first."""
    causes = [v[0] for v in row.values()]
    return next((r for r in SAME if r in causes), causes[0])


def summarise(target, ledger_rows, windows):
    """ledger_rows: start -> (result, compiled records seen, literal bytes)."""
    total = Counter()
    causes, tables = defaultdict(Counter), Counter()
    for start in target.fdes:
        fde, lsda = record_bytes(target, start)
        groups = ['all']
        if start in windows:
            groups.append('compared')
            if windows[start]:
                groups.append('raw_equal_code')
        if start in ledger_rows:
            result, variants, literal = ledger_rows[start]
            groups.append('rebuilt')
            causes[result].update(windows=1, fde_bytes=fde, lsda_bytes=lsda)
            if result == 'equal':
                groups.append('equal')
                if variants > 1:
                    groups.append('equal_among_several_records')
                if literal < WEAK:
                    groups.append('equal_under_8_literal_bytes')
                if windows.get(start):
                    groups.append('equal_raw_equal_code')
        for g in groups:
            total.update({f'{g}.functions': 1, f'{g}.fde_bytes': fde, f'{g}.lsda_bytes': lsda,
                          f'{g}.lsdas': bool(lsda)})
    nested = defaultdict(dict)
    for key, value in total.items():
        group, field = key.split('.')
        nested[group][field] = value
    return dict(groups=dict(nested), results={k: dict(v) for k, v in sorted(causes.items())})


def open_windows(ledger, results):
    """Compared windows without a rebuilt function: sizes, source packet and the reason known here."""
    packets, lines = {}, ['packet\treason\twindows\tfde_bytes\tlsda_bytes\tstarts']
    for shard in [ROOT / 'research/byte-windows.json', *sorted((ROOT / 'research/byte-windows').glob('*.json'))]:
        for w in json.loads(shard.read_bytes())['windows']:
            match = re.search('research/work-items/([^/]+)', w.get('source', {}).get('path', ''))
            packets[w['start']] = (match[1] if match else '-', w.get('dependency'))
    built, failed = set(), set()
    for h in ledger.harnesses:
        match = re.search('research/work-items/([^/@]+)', h['name'])
        if match:
            (built if h['functions'] else failed).add(match[1])
    total, rows = defaultdict(Counter), defaultdict(list)
    for start in sorted(ledger.windows.keys() - results.keys()):
        packet, dependency = packets.get(start, ('-', None))
        reason = ('native' if dependency == 'native-libraries' else 'other-build' if packet in built else
                  'build-failed' if packet in failed else 'not-built')
        fde, lsda = record_bytes(ledger.target, start)
        total[reason].update(windows=1, fde_bytes=fde, lsda_bytes=lsda)
        rows[packet, reason].append((start, fde, lsda))
    for (packet, reason), group in sorted(rows.items(), key=lambda item: (-len(item[1]), item[0])):
        lines.append(f'{packet}\t{reason}\t{len(group)}\t{sum(g[1] for g in group)}\t{sum(g[2] for g in group)}\t'
                     + ' '.join(f'{g[0]:x}' for g in group))
    return lines, {k: dict(v) for k, v in sorted(total.items())}


def report(ledger):
    symbols, rows = {}, ['start\tresult\trecord\tseen\tliteral\tharness\tsymbol']
    plain = {}
    for start, row in sorted(ledger.rows.items()):
        if start not in ledger.windows:
            continue
        result = verdict(row)
        ident, (why, harness, symbol, literal) = next((k, v) for k, v in row.items() if v[0] == result)
        number = symbols.setdefault(symbol, len(symbols))
        rows.append(f'{start:x}\t{result}\t{ident}\t{len(row)}\t{literal}\t{harness}\t{number}')
        plain[start] = (result, len(row), literal)
    (HERE / 'results.tsv').write_text('\n'.join(rows) + '\n', encoding="utf-8")
    (HERE / 'symbols.tsv').write_text(''.join(f'{n}\t{s}\n' for s, n in symbols.items()), encoding="utf-8")
    keys = ('name', 'functions', 'bound', 'new_windows', 'new_equal', 'note')
    (HERE / 'harnesses.tsv').write_text('id\t' + '\t'.join(keys) + '\n' + ''.join(
        f'{i}\t' + '\t'.join(str(h[k]) for k in keys) + '\n' for i, h in enumerate(ledger.harnesses)), encoding="utf-8")
    lines, others = prior(ledger.target, plain)
    (HERE / 'prior.tsv').write_text('\n'.join(lines) + '\n', encoding="utf-8")
    left, reasons = open_windows(ledger, plain)
    (HERE / 'open.tsv').write_text('\n'.join(left) + '\n', encoding="utf-8")
    out = dict(target_sha256=unwind.SHA256, rustc='1.95.0 (59807616e 2026-04-14)', header=header(ledger.target), prior=others, open=reasons,
               **summarise(ledger.target, plain, ledger.windows))
    (HERE / 'summary.json').write_text(json.dumps(out, indent=1) + '\n', encoding="utf-8")
    return out


def prior(target, results):
    """Windows whose records other packets compared, and whether this reader agrees with them."""
    folders = [ROOT / 'research/work-items' / name for name in PRIOR]
    folders += sorted((ROOT / 'research/work-items').glob('RE-001-i11364-*-unwind'))
    rows, texts = {}, Counter()
    for folder in folders:
        for path in (folder / 'records.json', folder / 'measurements.json'):
            stack = [json.loads(path.read_bytes())] if path.exists() else []
            while stack:
                node = stack.pop()
                stack += node if isinstance(node, list) else node.values() if isinstance(node, dict) else []
                if not isinstance(node, dict):
                    continue
                value = next((node[k] for k in ('start', 'target_va', 'node_va') if k in node), None)
                start = int(value, 16) if isinstance(value, str) and value.startswith('0x') else None
                if start not in target.fdes:
                    continue
                rows.setdefault(start, folder.name)
                want = target.frame(start)
                tail = want['cfa']
                # Those packets keep or drop the augmentation byte, alignment and padding, all zeros.
                for key, forms in (('program', (tail, tail[1 + tail[0]:])), ('lsda', (want['lsda'] or b'',))):
                    if isinstance(node.get(key), str):
                        same = bytes.fromhex(node[key]).rstrip(b'\0') in [f.rstrip(b'\0') for f in forms]
                        texts[f'{key}_agree' if same else f'{key}_differ'] += 1
    lines = ['start\tpacket\tresult_here'] + [
        f'{start:x}\t{name}\t{results[start][0] if start in results else "-"}' for start, name in sorted(rows.items())]
    return lines, dict(windows=len(rows), packets=len(set(rows.values())), also_here=len(rows.keys() & results.keys()),
                       result_here=dict(Counter(results[s][0] for s in rows if s in results)), compiled_bytes=dict(texts))


def ledger(results=None, harnesses=None):
    """Window start -> (result, record, note of the harness row it names) from results.tsv and harnesses.tsv."""
    notes = {}
    for line in (harnesses or (HERE / 'harnesses.tsv').read_text(encoding="utf-8")).splitlines()[1:]:
        p = line.split('\t')
        notes[p[0]] = p[6] if len(p) > 6 else ''
    out = {}
    for line in (results or (HERE / 'results.tsv').read_text(encoding="utf-8")).splitlines()[1:]:
        p = line.split('\t')
        out[int(p[0], 16)] = (p[1], p[2], notes.get(p[5]))
    return out


def closed_by_kept_build(target, start, before, rows):
    """Whether the ledger rows moved window `start` from the open verdict `before` to equal on a kept build's
    evidence: its row is now equal, its record is the node's own, and the harness row it names was added by
    amend.py (a kept cargo target folder folded in after the bulk run). A window that was equal, had no row, or
    that is now open or equal without such a build is not closed."""
    row = rows.get(start)
    return (before not in ('-', 'equal') and row is not None and row[0] == 'equal'
            and row[1] == digest(target.frame(start)) and (row[2] or '').startswith('amend.py'))


def check(target):
    """Recompute every committed verdict that can be decided without a compiler."""
    windows, rows = registry_windows(target), {}
    for line in (HERE / 'results.tsv').read_text(encoding="utf-8").splitlines()[1:]:
        start, result, ident, seen, literal, _, _ = line.split('\t')
        start = int(start, 16)
        unwind.require((digest(target.frame(start)) == ident) == (result == 'equal'), f'{start:#x}: stale verdict')
        rows[start] = (result, int(seen), int(literal))
    saved = json.loads((HERE / 'summary.json').read_text(encoding="utf-8"))
    unwind.require(saved['header'] == header(target) and saved['header']['equal'], '.eh_frame_hdr')
    live = summarise(target, rows, windows)
    for group in ('all', 'rebuilt', 'equal', 'equal_among_several_records', 'equal_under_8_literal_bytes'):
        unwind.require(live['groups'].get(group) == saved['groups'].get(group), f'{group} totals')
    unwind.require(live['results'] == saved['results'], 'result totals')
    return live, len(rows), sum(start not in windows for start in rows)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--header', action='store_true')
    ap.add_argument('--check', action='store_true')
    ap.add_argument('--build', nargs='+', type=Path, metavar='DIR')
    ap.add_argument('--rustc', type=Path, metavar='LIST', help='file with one source path per line')
    ap.add_argument('--objects', nargs=2, metavar=('NAME', 'DIR'))
    ap.add_argument('--sysroot', action='store_true')
    ap.add_argument('--merge', nargs='+', type=Path, default=[], help='ledgers of other runs, for --report')
    ap.add_argument('--report', action='store_true')
    ap.add_argument('--jobs', type=int, default=3)
    ap.add_argument('--limit', type=float, default=float('inf'), help='stop starting builds after this many seconds')
    args = ap.parse_args()
    target = unwind.load_target()
    if args.header:
        print(json.dumps(header(target), indent=1))
    if args.build or args.rustc or args.objects or args.sysroot or args.report:
        ledger, began = Ledger(target), time.time()
        done = {h['name'] for h in ledger.harnesses}
        if args.sysroot:
            for row in sysroot(ledger):
                print(json.dumps(row), flush=True)
            print('padding rule', json.dumps(padding_rule()))
            ledger.save()
        if args.objects:
            print(json.dumps(ledger.add_objects(args.objects[0], objects(Path(args.objects[1])))))
            ledger.save()
        for crate in args.build or []:
            if str(crate.resolve().relative_to(ROOT)) in done or time.time() - began > args.limit:
                continue
            print(json.dumps(build(ledger, crate, args.jobs)), flush=True)
            ledger.save()
        if args.rustc:
            files = [Path(line) for line in args.rustc.read_text(encoding="utf-8").split() if line not in done]
            for i, row in enumerate(rustc(ledger, files, args.jobs)):
                print(json.dumps(row), flush=True)
                if i % 100 == 99:
                    ledger.save()
            ledger.save()
        for path in args.merge:
            print('merged', path.name, ledger.merge(path)[0], 'harnesses')
        if args.report:
            print(json.dumps(report(ledger), indent=1))
    if args.check:
        live, rows, dropped = check(target)
        print(f'{rows} windows rechecked, {dropped} no longer registered as compared')
        print(json.dumps(live, indent=1))


if __name__ == '__main__':
    main()
