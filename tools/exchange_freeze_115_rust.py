"""Replay the selected node115 exchange prelude, then compare independent Rust."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
def _search_strict(value, method, needle, *args):
    """find/rfind/index/rindex/count that refuse an empty needle.

    On str/bytes, an empty needle never means "not found":
    "abc".find("") is 0, "abc".index("") is 0 and "abc".count("")
    is 4, so a computed needle that silently collapsed to ""
    (a missing marker, a stripped field, an empty config entry)
    reports a match at position 0 / a count of len(value)+1
    instead of failing where the needle was produced. Reject an
    empty str/bytes needle on a str/bytes value; every other
    call (non-empty needle, optional start/end, and non-text
    containers such as list.index) delegates unchanged.
    """
    if isinstance(value, (str, bytes)) \
            and isinstance(needle, (str, bytes)) and not needle:
        raise ValueError(
            "%s needle is empty; refusing to report a match "
            "throughout %r" % (method, value))
    return getattr(value, method)(needle, *args)



ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-014-exchange-freeze-prelude-115'
COMPONENT = ROOT / 'src/node115-exchange-freeze-prelude'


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
        need(_search_strict(source, 'count', before) == 1, 'compiled mutation binding')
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
    (output / 'build-result.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps({k: report[k] for k in ('profiles', 'compiled_mutants', 'raw_own_rlib_equal')}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rustc', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    build(args.rustc, args.output)
