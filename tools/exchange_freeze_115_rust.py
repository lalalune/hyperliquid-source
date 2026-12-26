"""Replay the selected node115 exchange prelude, then compare independent Rust."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-014-exchange-freeze-prelude-115'
COMPONENT = ROOT / 'src/node115-exchange-freeze-prelude'


def _exact_json_value(value, path="$"):
    """Return value as an exact JSON value or refuse it.

    Evidence packets must not silently rewrite what the analysis
    produced: json.dumps by default emits the invalid JSON tokens
    NaN/Infinity, coerces non-string dict keys to strings (so 1 and
    True collide and one entry silently overwrites the other), and
    passes lone-surrogate escapes through to the packet file.  Only
    exact JSON values are accepted here; anything else is refused
    before any packet text is produced.
    """
    kind = type(value)
    if value is None or kind is bool or kind is int:
        return value
    if kind is float:
        if value != value or value in (float('inf'), float('-inf')):
            raise ValueError(
                "exact JSON packet refuses non-finite float at %s: %r"
                % (path, value))
        return value
    if kind is str:
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in value):
            raise ValueError(
                "exact JSON packet refuses lone surrogate at %s" % path)
        return value
    if kind is list or kind is tuple:
        return [_exact_json_value(item, "%s[%d]" % (path, index))
                for index, item in enumerate(value)]
    if kind is dict:
        exact = {}
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError(
                    "exact JSON packet refuses non-string key at %s: %r "
                    "(json.dumps would coerce it and colliding keys "
                    "would silently overwrite each other)" % (path, key))
            if any(0xD800 <= ord(ch) <= 0xDFFF for ch in key):
                raise ValueError(
                    "exact JSON packet refuses lone-surrogate key at %s"
                    % path)
            exact[key] = _exact_json_value(item, "%s.%s" % (path, key))
        return exact
    raise ValueError(
        "exact JSON packet refuses %s at %s: %r (it has no exact JSON "
        "form and must not be stringified into the packet)"
        % (kind.__name__, path, value))


def _exact_json_text(value, **kwargs):
    """json.dumps for evidence packets, with exactness enforced first.

    Well-formed packets render byte-for-byte as json.dumps rendered
    them; fabricated values are refused with ValueError instead of
    being written as invalid or lossy JSON.  A default= stringifier
    is dropped: after exact validation it could only mask a value
    that should have been refused.
    """
    kwargs.pop("default", None)
    kwargs["allow_nan"] = False
    return json.dumps(_exact_json_value(value), **kwargs)


def need(ok, message):
    # A truthy spelling (1, "false", [1]) passed as the checked fact,
    # and a non-str message rode into the error unchecked.
    if type(ok) is not bool or type(message) is not str:
        raise TypeError('need requires exact bool condition and str message')
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


MUTATIONS = [
    ('first-gate-order', 'if !fixed && past', 'if past'),
    ('outer-tag', 'outer_tag == 2', 'outer_tag == 3'),
    ('fixed-period', 'height.is_multiple_of(10_000)', 'height.is_multiple_of(1_000)'),
    ('second-target', '    if past {\n        return Selection::PastTargetBoundary;\n    }', '    // omit second target gate'),
    ('secondary-period', 'height.is_multiple_of(cadence.get())', 'height.is_multiple_of(10_000)')]


def build(rustc, output):
    # Check the pinned compiler before creating output or replaying the
    # freeze: a wrong/missing rustc otherwise leaves a partial output
    # directory that then blocks every retry as 'output must be new'.
    version = subprocess.check_output([str(rustc), '-Vv'], text=True)
    need(version.startswith('rustc 1.94.1 ('), 'pinned compiler required')
    # Validate every mutation binding, including the secondary
    # '|cadence|' rename the secondary-period mutant also needs,
    # before creating the must-be-new output directory. The rename
    # was an unchecked replace inside the mutant loop: a drifted
    # spelling silently left 'cadence' unused, the mutant compile
    # then failed under -D warnings, and the stranded output made
    # every retry fail with 'output must be new'.
    source = (COMPONENT / 'lib.rs').read_text()
    for name, before, after in MUTATIONS:
        need(source.count(before) == 1, 'compiled mutation binding')
    need(source.count('|cadence|') == 1, 'compiled mutation binding')
    need(not output.exists(), 'output must be new')
    output.mkdir(parents=True)
    replay = output / 'native-replay'
    subprocess.run([sys.executable, str(ROOT / 'tools/exchange_freeze_115_freeze.py'), str(replay)], check=True)
    for file in ('owners.json', 'native-controls.json', 'selected-instructions.json'):
        need((replay / file).read_bytes() == (PACKET / file).read_bytes(), 'native evidence differs: ' + file)
    freeze = json.loads((PACKET / 'FREEZE.json').read_text())
    need(not freeze['new115_source_exists'], 'expected pre115source freeze')
    current = json.loads((replay / 'FREEZE.json').read_text())
    for field in freeze:
        if field != 'new115_source_exists':
            need(current[field] == freeze[field], 'freeze differs: ' + field)
    inputs = (replay / 'inputs.tsv').read_bytes(); expected = (replay / 'expected.tsv').read_bytes()
    need(sha(inputs) == freeze['input_sha256'] and sha(expected) == freeze['expected_sha256'], 'frozen corpus differs')
    commands = []

    def run(argv, **kw):
        argv = list(map(str, argv)); commands.append(argv)
        return subprocess.run(argv, capture_output=True, text=True, **kw)

    def compile_library(source, folder, opt):
        folder.mkdir()
        lib = folder / 'libnode115_exchange_freeze_prelude.rlib'
        p = run([rustc, '--edition=2021', '--crate-name', 'node115_exchange_freeze_prelude', '--crate-type', 'rlib',
                 '-C', f'opt-level={opt}', '-C', 'codegen-units=1', '-C', 'overflow-checks=on',
                 '-D', 'warnings', source, '-o', lib])
        need(p.returncode == 0, p.stderr)
        exe = folder / 'driver'
        p = run([rustc, '--edition=2021', '-D', 'warnings', COMPONENT / 'input_only_driver.rs',
                 '--extern', f'node115_exchange_freeze_prelude={lib}', '-o', exe])
        need(p.returncode == 0, p.stderr)
        p = run([exe], input=inputs.decode()); need(p.returncode == 0, p.stderr)
        (folder / 'stdout.tsv').write_text(p.stdout)
        return lib, p.stdout.encode()

    def smoke(source, folder):
        exe = folder / 'smoke'
        p = run([rustc, '--edition=2021', '--test', '-D', 'warnings', source, '-o', exe])
        need(p.returncode == 0, p.stderr)
        p = run([exe]); (folder / 'smoke-output.txt').write_text(p.stdout + p.stderr)
        return p.returncode

    profiles = {}
    for opt in (0, 3):
        folder = output / f'o{opt}'; lib, answer = compile_library(COMPONENT / 'lib.rs', folder, opt)
        need(answer == expected, 'compiled Rust differs')
        need(smoke(COMPONENT / 'lib.rs', folder) == 0, 'native smoke failed')
        profiles[str(opt)] = {'rows': freeze['rows'], 'match': True, 'stdout_sha256': sha(answer)}
    controls = []
    for name, before, after in MUTATIONS:
        folder = output / ('mutant-' + name); folder.mkdir()
        changed = folder / 'lib.rs'
        variant = source.replace(before, after)
        if name == 'secondary-period': variant = variant.replace('|cadence|', '|_cadence|', 1)
        changed.write_text(variant)
        (folder / 'target-smoke.tsv').write_bytes((COMPONENT / 'target-smoke.tsv').read_bytes())
        _, answer = compile_library(changed, folder / 'build', 3)
        actual = answer.splitlines(); wanted = expected.splitlines()
        mismatch = sum(a != b for a, b in zip(actual, wanted))
        need(len(actual) == len(wanted) and mismatch > 0, 'compiled mutant escaped')
        code = smoke(changed, folder); need(code != 0, 'compiled mutant passed frozen smoke')
        controls.append({'name': name, 'mismatches': mismatch, 'smoke_exit': code})
    repeat, answer = compile_library(COMPONENT / 'lib.rs', output / 'o3-repeat', 3)
    raw = (output / 'o3/libnode115_exchange_freeze_prelude.rlib').read_bytes()
    need(raw == repeat.read_bytes() and answer == expected, 'own repeat differs')
    report = {'freeze_commit': '15b4cfe8', 'profiles': profiles, 'compiled_mutants': controls,
              'raw_own_rlib_equal': True, 'source_sha256': sha(source.encode()), 'rlib_sha256': sha(raw),
              'rustc': version, 'commands': commands, 'captured_process_executed': False, 'helper_calls': 0}
    (output / 'build-result.json').write_text(_exact_json_text(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('profiles', 'compiled_mutants', 'raw_own_rlib_equal')}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rustc', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    build(args.rustc, args.output)
