"""Reproduce the original #115 checkpoint link checks in a throwaway, pinned view."""
import argparse
import ast
import json
from difflib import unified_diff
from hashlib import sha256
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
NODE = Path('artifacts/node/115/hl-node')
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
WI = Path('research/work-items')
PREFIX = 'RE-009-i3910-'
REF = WI / (PREFIX + 'storage-reference-check')
BASE = WI / (PREFIX + 'storage-integration/baseline')
HUB = WI / 'RE-009-node115-db-hub-ownership/Cargo.lock'
VERIFIER = REF / 'verify.py'
OLD = {
    VERIFIER: '3f7bc06d241b05aacefb0b24b4294b2104e4fd35ac65ee9cb5c02f152129401a',
    REF / 'offline.log': 'ac4e14ba01f9f82e62339270ad24426752423a35fd44de0003b7e5f6f3198396',
    HUB: 'e9a2462150daa7ce51cb7a2482697efbd8aa33ee91058864da880850ded48469',
}
AUDIT = 'storage-reference-check/verify.py --self-test'
LOAD = 'load-reference/check.py'
HUBS = 'hub-followup/verify_hubs.py'
ARCHIVES = 'hub-reference/replay.py --archives'
# (first and last lines of original output, diagnostic from the current view)
CASES = {
    LOAD: (26, 37, 'reference changed: verify.py'),
    'save-reference/replay.py': (1006, 1024, 'reference changed: verify.py'),
    'save-followup/evidence.py': (142, 151, 'reference changed: verify.py'),
    'scan-reference/replay.py': (179, 193, 'changed audit verify.py'),
    'marker-reference/check.py --self-test': (133, 154, 'verify.py'),
    'checked-reference/check.py --self-test': (1067, 1102, str(VERIFIER)),
    'checked-reference/callbacks.py --self-test': (611, 614, str(VERIFIER)),
    'checked-reference/expectation.py --self-test': (1109, 1112, str(VERIFIER)),
    'checked-reference/residuals.py --self-test': (1116, 1118, str(VERIFIER)),
    HUBS: (1, 21, str(VERIFIER)),
    'hub-reference/replay.py': (1, 11, 'comparison.json'),
    ARCHIVES: (1, 11, 'comparison.json from record.log'),
}


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def digest(data):
    return sha256(data).hexdigest()


def populate(root, stage):
    """Exactly the files opened for the static checks. Never link a writable output."""
    manifest = (HERE / 'INPUTS.sha256').read_bytes()
    require(digest(manifest) == '7ced4fdda38e96bcea98715aec5616ae306f8913edf49a44da6b07aca3a33076', 'input pins')
    for line in manifest.decode().splitlines():
        pin, name = line.split('  ', 1)
        path = Path(name)
        source, dest = root / path, stage / path
        data = source.read_bytes()
        require(digest(data) == pin, name)
        dest.parent.mkdir(exist_ok=True, parents=True)
        if path == NODE or path.parent == Path('research/byte-windows'):
            dest.symlink_to(source)
        else:
            dest.write_bytes(data)
    require(digest((stage / NODE).read_bytes()) == TARGET, 'node #115')


def reverse(stage):
    """Reverse only the pinned zero-context hunks, then reproduce the entire forward diff."""
    patch = (HERE / 'forward.patch').read_bytes()
    require(digest(patch) == '9587abc9477a644c755e55ff336b9796252d84df7cdadd42d7b6bb37a2045240', 'patch')
    rebuilt, previous = [], {}
    sections = re.split(r'(?m)^--- a/', patch.decode())[1:]
    for (path, expected), section in zip(OLD.items(), sections, strict=True):
        name, dest, changes = section.split('\n', 2)
        require(name == str(path) and dest == '+++ b/'+name, 'patch path')
        current = (stage / path).read_text(encoding="utf-8").splitlines(True)
        lines = current.copy()
        hunks = re.split(r'(?m)^@@ -[0-9,]+ \+(\d+)(?:,\d+)? @@\n', changes)
        for start, text in reversed(list(zip(hunks[1::2], hunks[2::2], strict=True))):
            at = int(start)-1
            old, new = ([s[1:] for s in text.splitlines(True) if s[0] == sign] for sign in '-+')
            require(new and lines[at:at+len(new)] == new, 'mismatched hunk '+name)
            lines[at:at+len(new)] = old
        previous[path] = ''.join(lines).encode()
        require(digest(previous[path]) == expected, 'old '+name)
        rebuilt.extend(unified_diff(lines, current, 'a/'+name, 'b/'+name, n=0))
    require(''.join(rebuilt).encode() == patch, 'forward round trip')
    return previous


def functions(text):
    return {fn.name: ast.get_source_segment(text, fn) for fn in ast.parse(text).body
            if isinstance(fn, ast.FunctionDef)}


def invoke(stage, command, failure=None):
    args = [str(WI / (PREFIX + command.split()[0])), *command.split()[1:]]
    print('$ python3 -B', *args, flush=True)
    env = dict(os.environ, TMPDIR=str(stage), OPENBLAS_NUM_THREADS='1')
    env.pop('PYTHONPATH', None)
    proc = subprocess.run([sys.executable, '-B', *args], cwd=stage, env=env, capture_output=True)
    if failure is not None:
        message = proc.stderr.decode().replace(str(stage)+'/', '').strip().splitlines()
        require(proc.returncode == 1 and message and message[-1] == 'ValueError: '+failure,
                (command, proc.returncode, message))
        print('exit 1', message[-1])
        return
    require(proc.returncode == 0 and not proc.stderr, (command, proc.returncode, proc.stderr))
    print(proc.stdout.decode(), end='')
    return proc.stdout


def compare(stage, command, first, last):
    packet = command.split('/')[0]
    log = 'replay.log' if packet.startswith('hub-') else 'offline.log'
    original = (stage / WI / (PREFIX + packet) / log).read_bytes().splitlines(True)
    output = invoke(stage, command)
    if command == LOAD:
        # Replaying the saved records reads #115 only. A fresh compiler link also reads the probe.
        expected = (original[25:33] +
                    [b'vector grow 100 -> 233 bytes and 4 allocator slots rechecked in 1 ELF(s)\n'] +
                    original[34:37] + [b'replayed saved observations against target and earlier placements\n'])
        require(original[33] == expected[8].replace(b'in 1 ELF', b'in 2 ELF'), 'load build A')
        require(original[25:33] != original[53:61] and original[34:37] == original[62:65], 'load build B')
    elif command == ARCHIVES:
        expected = (original[:9] * 2 +
                    [b'18 capture hashes, both comparisons, compiler bytes, unwind and fields agree\n'] +
                    original[9:])
    else:
        expected = original[first-1:last]
    require(output and b''.join(expected) == output, 'original output '+command)


def differences(stage):
    def read(folder):
        lines = (stage / folder / 'differences.tsv').read_text(encoding="utf-8").splitlines()
        return [tuple(line.split('\t')[:3]) for line in lines[1:]]

    old, now = read(BASE), read(REF)
    require((len(old), len(now)) == (361, 276), 'audit populations')
    for name, totals in [('load', (74, 23)), ('save', (20, 10)), ('scan', (16, 16))]:
        rows = stage / WI / (PREFIX + name + '-reference/records.json')
        roots = {r['start'] for r in json.loads(rows.read_bytes())}
        prior, current = ({r for r in records if r[0] in roots} for records in (old, now))
        require((len(prior), len(current)) == totals and (prior == current) == (name == 'scan'), name)
        print(name, 'original differences', len(prior), 'current', len(current))


def run(stage, blocked):
    previous = reverse(stage)
    old = functions(previous[VERIFIER].decode())
    now = functions((stage / VERIFIER).read_text(encoding="utf-8"))
    same = {name for name in old if old[name] == now.get(name)}
    require(same == {'check', 'table', 'labels', 'storage', 'summary', 'controls'}, 'classifier source')
    print('node #115', TARGET)
    print('unchanged check()', digest(old['check'].encode()))
    differences(stage)
    if blocked:
        print('Current sources with the original scripts')
        for command, (_, _, error) in CASES.items():
            invoke(stage, command, error)
    else:
        print('Current audit')
        compare(stage, AUDIT, 2, 3)
    for path in (VERIFIER, REF / 'offline.log'):
        (stage / path).write_bytes(previous[path])
    if blocked:
        print('Original verifier with current differences.tsv')
        invoke(stage, LOAD, 'reference differences')
    for name in ('records.json', 'differences.tsv'):
        (stage / REF / name).write_bytes((stage / BASE / name).read_bytes())
    if blocked:
        print('Original verifier and table with current hub lock')
        invoke(stage, HUBS, 'changed hub probe or comparison inputs')
        invoke(stage, ARCHIVES, 'comparison.json from record.log')
        print('Independent damage to classifier source and frozen records')
        for path in (REF / 'refs.py', BASE / 'records.json'):
            data = (stage / path).read_bytes()
            (stage / path).write_bytes(data+b'\n')
            invoke(stage, LOAD, 'reference changed: '+path.name)
            (stage / path).write_bytes(data)
        print('PASS 12 original failures, 3 incomplete restorations and 2 damaged inputs rejected')
        return
    (stage / HUB).write_bytes(previous[HUB])
    print('Original audit')
    compare(stage, AUDIT, 2, 3)
    for command, (first, last, _) in CASES.items():
        compare(stage, command, first, last)
    print('PASS current audit, original audit and', len(CASES), 'static checkpoint replay commands')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--blocked', action='store_true', help='require the prior failures and damage controls')
    parser.add_argument('--root', type=Path, default=HERE.parents[2], help='repository root')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='oldcheck45-') as scratch:
        stage = Path(scratch).resolve()
        populate(args.root.resolve(), stage)
        run(stage, args.blocked)


if __name__ == '__main__':
    main()
