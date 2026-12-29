#!/usr/bin/env python3
"""MIT. Offline source rebuild and full-function unwind binding, node #115 only."""
import collections
import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as u


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def symbol_shape(name):
    # Rust's monomorphization hash is not a semantic identity. Code and operands
    # must independently bind each selected complete extent below.
    name = re.sub(r'\.llvm\.[0-9]+$', '', name)
    name = re.sub(r'(anon\.)[0-9a-f]{32}(\.)', r'\1HASH\2', name)
    return re.sub(r'17h[0-9a-f]{16}E$', '', name)


def encoded(frame):
    return {k: v.hex() if isinstance(v, bytes) else v for k, v in frame.items()}


def load_prior():
    path = ROOT / 'research/work-items/RE-006-node115-orderbook-serde-types/verify.py'
    spec = importlib.util.spec_from_file_location('prior_serde', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TargetView:
    def __init__(self, image):
        self.image = image
        self.fde = {a: r['end'] for a, r in image.fdes.items()}

    def at(self, va, size):
        for s in self.image.secs.values():
            if s['address'] <= va and va + size <= s['address'] + s['size']:
                off = s['offset'] + va - s['address']
                return s['name'], self.image.data[off:off + size]
        return None, b''

    def body(self, va):
        return self.image.body(va, self.fde[va] - va)

    def operand(self, at):
        return at + 4 + int.from_bytes(self.at(at, 4)[1], 'little', signed=True)


def code_equal(body, rels, original):
    if any(r['kind'] not in (2, 4, 9, 41, 42) or r['width'] != 4 for r in rels):
        return False
    fields = tuple(sorted((r['offset'], 4) for r in rels))
    if any(a < 0 or a + n > len(body) for a, n in fields):
        return False
    # No instruction relaxation or padding mask: actual four-byte operands only.
    return u.same_code(body, fields, original)


def controls(body, rels, original, frame, target):
    counts = collections.Counter()
    require(not code_equal(body[:-1], rels, original), 'truncation accepted')
    require(not code_equal(body + b'\0', rels, original), 'extension accepted')
    counts['extent_rejected'] += 2
    masked = {i for r in rels for i in range(r['offset'], r['offset'] + 4)}
    for pos in (next(i for i in range(len(body)) if i not in masked),
                next(i for i in reversed(range(len(body))) if i not in masked)):
        changed = bytearray(body)
        changed[pos] ^= 1
        require(not code_equal(changed, rels, original), 'edge mutation accepted')
        counts['unmasked_edge_rejected'] += 1
    if rels:
        changed = bytearray(body)
        changed[rels[0]['offset']] ^= 1
        require(code_equal(changed, rels, original), 'real relocation mutation rejected')
        counts['relocation_positive'] += 1
        # Removing an actual mismatching operand must expose a difference.
        r = next(r for r in rels if body[r['offset']:r['offset'] + 4] != original[r['offset']:r['offset'] + 4])
        require(not code_equal(body, [x for x in rels if x is not r], original), 'dropped relocation accepted')
        counts['dropped_relocation_rejected'] += 1
    for key in u.FIELDS:
        changed = copy.deepcopy(frame)
        if key == 'range': changed[key] += 1
        elif key == 'personality': changed[key] = 'wrong_personality'
        elif key == 'types': changed[key] = ['wrong_type']
        elif changed[key] is None: changed[key] = b'\x01'
        else: changed[key] = bytes([changed[key][0] ^ 1]) + changed[key][1:]
        require(key in u.differences(changed, target), key + ' corruption accepted')
        counts[key + '_rejected'] += 1
    return counts


def main():
    inputs = json.loads((HERE / 'inputs.json').read_text(encoding="utf-8"))
    for path, digest in inputs.items():
        require(sha((ROOT / path).read_bytes()) == digest, 'input drift: ' + path)
    selection = json.loads((HERE / 'selection.json').read_text(encoding="utf-8"))
    require(selection['target_sha256'] == u.SHA256, 'target identity drift')
    raw = (ROOT / u.TARGET).read_bytes()
    require(sha(raw) == u.SHA256, 'target digest mismatch')
    target = u.Image(raw, u.TARGET_NAMES)
    view, prior = TargetView(target), load_prior()
    version = subprocess.check_output(['rustc', '+1.95.0', '--version'], text=True).strip()
    require(version == 'rustc 1.95.0 (59807616e 2026-04-14)', 'compiler drift')
    require('registry+' not in (HERE / 'harness/Cargo.lock').read_text(encoding="utf-8"), 'nonlocal dependency')
    records = selection['records']
    require({r['start'] for r in records} == {int(x, 16) for x in selection['open_record']['starts'].split()}, 'selection drift')
    require(symbol_shape('anon.' + 'a' * 32 + '.3.llvm.12') == 'anon.HASH.3', 'anonymous hash normalization')
    require(symbol_shape('anon.' + 'b' * 32 + '.4.llvm.12') != 'anon.HASH.3', 'anonymous index erased')
    require(symbol_shape('_ZN3foo17h' + 'a' * 16 + 'E') != symbol_shape('_ZN3bar17h' + 'a' * 16 + 'E'), 'symbol identity erased')
    all_controls, results = collections.Counter(), []
    with tempfile.TemporaryDirectory(prefix='.replay-', dir=HERE) as tmp:
        tmp = Path(tmp)
        env = dict(os.environ, CARGO_HOME=str(tmp / 'cargo-home'), CARGO_TARGET_DIR=str(tmp / 'build'),
                   RUSTFLAGS='-C save-temps', CARGO_BUILD_JOBS='2', CARGO_NET_OFFLINE='true')
        command = ['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked',
                   '--manifest-path', str(HERE / 'harness/Cargo.toml')]
        build = subprocess.run(command, cwd=ROOT, env=env, capture_output=True, text=True)
        print(build.stderr.replace(str(tmp), '@BUILD@').replace(str(ROOT), '@ROOT@'), file=sys.stderr)
        require(build.returncode == 0, 'offline build failed')
        # Independently validate paths in rustc dep-info; Cargo package hashes do
        # not establish which source bytes the compiler actually opened.
        used = set()
        for dep in (tmp / 'build').rglob('*.d'):
            for line in dep.read_text(encoding="utf-8").splitlines():
                if not line.endswith(':'):
                    continue
                path = Path(line[:-1].replace('\\ ', ' '))
                if not path.is_absolute(): path = HERE / 'harness' / path
                path = path.resolve()
                if not path.is_file() or path.is_relative_to(tmp): continue
                require(path.is_relative_to(ROOT), 'source outside replay root')
                rel = path.relative_to(ROOT).as_posix()
                if not path.is_relative_to(HERE):
                    require(rel in inputs and sha(path.read_bytes()) == inputs[rel], 'unpinned compiler input: ' + rel)
                    used.add(rel)
        built, objects = {}, []
        for path in sorted((tmp / 'build/release/deps').glob('orderbook_serde_types-*.rcgu.o')):
            blob = path.read_bytes()
            if blob[:4] != b'\x7fELF' or path.name.endswith('.rcgu.o.rcgu.o'): continue
            obj = u.Object(blob)
            funcs = list(prior.functions(path))
            built.update({n: (b, rs) for n, b, rs in funcs})
            objects.append((obj, funcs))
        for rec in sorted(records, key=lambda r: r['start']):
            start, end = rec['start'], rec['end']
            require(view.fde[start] == end, 'target FDE extent drift')
            original, tf = view.body(start), target.frame(start)
            candidates = []
            for obj, funcs in objects:
                positions = {name: (sec, off, size) for names, sec, off, size in obj.functions() for name in names}
                for name, body, rels in funcs:
                    if symbol_shape(name) != symbol_shape(rec['symbol']) or not code_equal(body, rels, original): continue
                    sec, off, size = positions[name]
                    require(size == end - start, 'compiled extent mismatch')
                    cf = obj.frame(sec, off)
                    require(cf is not None, 'missing compiled FDE')
                    operands = prior.resolve(view, start, body, rels, built)
                    all_controls.update(controls(body, rels, original, cf, tf))
                    # Preserve each distinct code/unwind twin, without granting
                    # names or same-sized functions ownership by themselves.
                    row = dict(symbol_shape=symbol_shape(name), code_sha256=sha(body),
                               raw_difference_offsets=[i for i, (a, b) in enumerate(zip(body, original)) if a != b],
                               relocations=[{k: symbol_shape(v) if k == 'symbol' else v for k, v in r.items()} for r in operands],
                               result=u.cause(cf, tf), compiled=encoded(cf))
                    if row not in candidates: candidates.append(row)
            require(candidates, 'no rebuilt complete code match: ' + hex(start))
            require(any(c['code_sha256'] == rec['source_body_sha256'] for c in candidates), 'prior source-body binding drift')
            require(all(c['result'] == 'equal' for c in candidates), 'unwind mismatch: ' + hex(start))
            # All selected records in this family genuinely lack an LSDA.
            require(tf['lsda'] is None and tf['personality'] is None, 'unexpected target LSDA')
            results.append(dict(start=hex(start), end=hex(end), target_code_sha256=sha(original),
                                target=encoded(tf), candidates=sorted(candidates, key=lambda c: json.dumps(c, sort_keys=True))))
    report = dict(target_sha256=u.SHA256, compiler=version, records=results,
                  compiler_source_paths=sorted(used), controls=dict(sorted(all_controls.items())))
    expected = HERE / 'expected.json'
    print(json.dumps(report, indent=2, sort_keys=True))
    require(report == json.loads(expected.read_text(encoding="utf-8")), 'replay results/path drift')


if __name__ == '__main__':
    main()
