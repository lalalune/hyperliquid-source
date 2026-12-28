"""Replay new node115 native evidence, then compare independently authored Rust."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
def _splitlines_strict(text, keepends=False):
    """splitlines() refusing exotic Unicode/byte line boundaries.

    Built-in str.splitlines() also breaks on \\v, \\f, \\x1c-\\x1e,
    \\x85, \\u2028 and \\u2029 (bytes.splitlines() on \\v, \\f,
    \\x1c-\\x1e and the raw byte \\x85), not only on \\n / \\r\\n.
    The evidence/manifest text split in this tool is canonical
    newline-delimited text, so one of those exotic boundaries inside
    a record silently splits it into two lines and shifts every
    line-based check that follows instead of failing. Reject them;
    canonical text (including \\r\\n and keepends) splits exactly as
    splitlines() split it.
    """
    if isinstance(text, str):
        exotic = "\v\f\x1c\x1d\x1e\x85\u2028\u2029"
        bad = [ch for ch in exotic if ch in text]
        if bad:
            raise ValueError(
                "text contains exotic line boundary %r; only canonical "
                "newlines are accepted" % bad[0])
        return text.splitlines(keepends)
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        bad = [b for b in (0x0B, 0x0C, 0x1C, 0x1D, 0x1E, 0x85) if b in raw]
        if bad:
            raise ValueError(
                "bytes contain exotic line boundary 0x%02x; only "
                "canonical newlines are accepted" % bad[0])
        return raw.splitlines(keepends)
    return text.splitlines(keepends)



ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-014-bootstrap-range-rust-115'
COMPONENT = ROOT / 'src/node115-bootstrap-range'


def need(ok, message):
    # A truthy spelling (1, "false", [1]) passed as the checked fact,
    # and a non-str message rode into the ValueError unchecked.
    if type(ok) is not bool or type(message) is not str:
        raise TypeError('need requires exact bool condition and str message')
    # A lone-surrogate message is exact str yet unrenderable: it
    # passed silently when ok, and when not ok the ValueError itself
    # crashed any UTF-8 log/report encoding it. Refuse statically.
    if any(0xD800 <= ord(ch) <= 0xDFFF for ch in message):
        raise TypeError('need message must not contain lone surrogates')
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


MUTATIONS = [
    ('strict-span', 'span > 30_000', 'span >= 30_000'),
    ('borrow', 'target.checked_sub(lower)', 'Some(target.wrapping_sub(lower))'),
    ('inclusive-lower', 'if lower > target', 'if lower >= target'),
    ('window99', 'saturating_add(99)', 'saturating_add(98)'),
    ('overflow', 'saturating_add(99)', 'wrapping_add(99)')]


def build(rustc, output):
    version = subprocess.check_output([str(rustc), '-Vv'], text=True)
    need(version.startswith('rustc 1.94.1 ('), 'pinned compiler required')
    # Validate every mutation binding before creating the must-be-new
    # output directory: the count check ran inside the mutant loop,
    # after the o0/o3 profiles, so a drifted binding stranded a
    # partial output and every retry failed with 'output must be new'.
    source = (COMPONENT / 'lib.rs').read_text()
    for name, before, after in MUTATIONS:
        need(source.count(before) == 1, 'compiled mutation binding')
    need(not output.exists(), 'output must be new')
    output.mkdir(parents=True)
    replay = output / 'native-replay'
    subprocess.run([sys.executable, str(ROOT / 'tools/bootstrap_range_115_freeze.py'), str(replay)], check=True)
    for file in ('native-context.json', 'native-controls.json', 'selected-instructions.json'):
        need((replay / file).read_bytes() == (PACKET / file).read_bytes(), 'native evidence differs: ' + file)
    freeze = json.loads((PACKET / 'FREEZE.json').read_text())
    need(not freeze['node115_production_source_exists'], 'expected pre115source freeze')
    current = json.loads((replay / 'FREEZE.json').read_text())
    for field in freeze:
        if field != 'node115_production_source_exists':
            need(current[field] == freeze[field], 'freeze differs: ' + field)
    inputs = (replay / 'inputs.tsv').read_bytes(); expected = (replay / 'expected.tsv').read_bytes()
    need(sha(inputs) == freeze['input_sha256'] and sha(expected) == freeze['expected_sha256'], 'frozen corpus differs')
    commands = []

    def run(argv, **kw):
        argv = list(map(str, argv)); commands.append(argv)
        return subprocess.run(argv, capture_output=True, text=True, **kw)

    def compile_library(source, folder, opt):
        folder.mkdir()
        lib = folder / 'libnode115_bootstrap_range.rlib'
        p = run([rustc, '--edition=2021', '--crate-name', 'node115_bootstrap_range', '--crate-type', 'rlib',
                 '-C', f'opt-level={opt}', '-C', 'codegen-units=1', '-C', 'overflow-checks=on',
                 '-D', 'warnings', source, '-o', lib])
        need(p.returncode == 0, p.stderr)
        exe = folder / 'driver'
        p = run([rustc, '--edition=2021', '-D', 'warnings', COMPONENT / 'input_only_driver.rs',
                 '--extern', f'node115_bootstrap_range={lib}', '-o', exe])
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
        changed = folder / 'lib.rs'; changed.write_text(source.replace(before, after, 1))
        (folder / 'target-smoke.tsv').write_bytes((COMPONENT / 'target-smoke.tsv').read_bytes())
        _, answer = compile_library(changed, folder / 'build', 3)
        actual = _splitlines_strict(answer); wanted = _splitlines_strict(expected)
        mismatch = sum(a != b for a, b in zip(actual, wanted))
        need(len(actual) == len(wanted) and mismatch > 0, 'compiled mutant escaped')
        code = smoke(changed, folder); need(code != 0, 'compiled mutant passed frozen smoke')
        controls.append({'name': name, 'mismatches': mismatch, 'smoke_exit': code})
    repeat, answer = compile_library(COMPONENT / 'lib.rs', output / 'o3-repeat', 3)
    raw = (output / 'o3/libnode115_bootstrap_range.rlib').read_bytes()
    need(raw == repeat.read_bytes() and answer == expected, 'own repeat differs')
    report = {'freeze_commit': '94620e3b', 'profiles': profiles, 'compiled_mutants': controls,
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
