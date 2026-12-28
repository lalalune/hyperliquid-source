#!/usr/bin/env python3
"""RE-001: replay the #115 entropy-provider rows through src/node115-entropy-provider.

1. Re-derive the 61 target rows from the pinned ELF by running the emulation
   packet's verify.py (it interprets 0x17718f0..0x1771bdc with hooked imports
   and fails on any drift from its vectors.tsv).
   It also runs RE-001-node115-rng-reseed-emulation/verify.py, which
   re-derives the 127 reseed rows that the composition test consumes.
2. Run the crate's tests in debug and release on Rust 1.95.0; the replay test
   compares status, both caches, the buffer and the whole trace of every row,
   the adapter test maps every 32-byte row to its EntropyOutcome, and the
   composition test drives the policy crate's reseed rows through the adapter.
3. Build compiled source mutants of src/lib.rs in a scratch copy under work/.
   Each must fail exactly the rows recorded for it across the three replays.

Default mode fails on any difference from verification.json; --write
regenerates it after review. The captured node is never executed.
"""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
CRATE = ROOT / 'src/node115-entropy-provider'
EMULATION = ROOT / 'research/work-items/RE-001-node115-entropy-provider-emulation'
VECTORS = EMULATION / 'vectors.tsv'
RESEED = ROOT / 'research/work-items/RE-001-node115-rng-reseed-emulation'
RESEED_ROWS = ROOT / 'src/node115-rng-buffer-selection/tests/target_emulation.tsv'
TOOLCHAIN = '+1.95.0'
SOURCES = ('Cargo.toml', 'Cargo.lock', 'src/lib.rs', 'tests/target_vectors.rs', 'tests/reseed_composition.rs')
REPLAYS = ('target_rows_replay_exactly', 'adapter_outcome_follows_target_status',
           'provider_outcomes_reproduce_reseed_rows')
# Two levels below the root, so the test's include_str! path still resolves.
SCRATCH = ROOT / 'work/entropy-provider-mutant'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'

# name: (exact unique text in src/lib.rs, replacement, what the mutant models)
MUTANTS = {
    'retry-errno-5': (
        'if status != EINTR {\n                return status;',
        'if status != EINTR && status != 5 {\n                return status;',
        'fill loops retry errno 5 as well as 4'),
    'probe-eperm-available': (
        '(errno != ENOSYS && errno != EPERM)', '(errno != ENOSYS)',
        'probe caches 1 after EPERM'),
    'probe-nonpositive-unavailable': (
        'u64::from(errno <= 0 || (errno', 'u64::from(errno > 0 && (errno',
        'probe caches 0 after errno <= 0'),
    'errno-0-not-floored': (
        'if errno > 0 {\n        errno.cast_unsigned()', 'if errno >= 0 {\n        errno.cast_unsigned()',
        'errno 0 is returned as status 0 instead of 0x80000001'),
    'overcount-clamped': (
        'if count > rest.len() {\n                return UNEXPECTED_RETURN;\n            }\n            filled += count;',
        'filled += count.min(rest.len());',
        'a return above the remaining length is clamped, not rejected'),
    'has-cache-only-1': (
        'if caches.has_getrandom != 0 {', 'if caches.has_getrandom == 1 {',
        'only cached 1, not any nonzero value, selects getrandom'),
    'zero-length-early-return': (
        '    // `0x1771904..0x177190f`: only UNINIT probes.',
        '    if dest.is_empty() {\n        return 0;\n    }\n    // `0x1771904..0x177190f`: only UNINIT probes.',
        'an empty request returns before the probe and initialization'),
    'no-recheck-under-lock': (
        '        // Double-checked under the mutex (`0x1771a01..0x1771a0c`).\n        if caches.fd == UNINIT {',
        '        caches.fd = UNINIT;\n        if caches.fd == UNINIT {',
        'a descriptor published while waiting for the mutex is ignored'),
    'fd-cache-full-width': (
        '    if caches.fd == UNINIT {\n        os.lock(', '    if caches.fd > u64::from(u32::MAX) {\n        os.lock(',
        'a cache word above 32 bits is treated as uninitialized'),
    'poll-eagain-not-retried': (
        'errno != EAGAIN && errno != EINTR as i32', 'errno != EINTR as i32',
        'poll retries only errno 4'),
    'poll-failure-keeps-fd': (
        '(errno != EAGAIN && errno != EINTR as i32) {\n            os.close(random);',
        '(errno != EAGAIN && errno != EINTR as i32) {',
        'a failed poll does not close the /dev/random descriptor'),
    'fill-result-i32': (
        '        if result > 0 {\n            // `sub rbx,rax; jb`',
        '        let result = result as i32 as isize;\n        if result > 0 {\n            // `sub rbx,rax; jb`',
        'both fill loops test only the low 32 bits of the result'),
    'probe-result-i32': (
        'if os.getrandom(&mut []) >= 0 {', 'if os.getrandom(&mut []) as i32 >= 0 {',
        'the probe tests only the low 32 bits of the result'),
    'probe-eagain-unavailable': (
        '(errno != ENOSYS && errno != EPERM)', '(errno != ENOSYS && errno != EPERM && errno != EAGAIN)',
        'probe caches 0 after errno 11'),
    'probe-retries-eintr': (
        '    if os.getrandom(&mut []) >= 0 {\n        return 1;\n    }\n    let errno = os.errno();',
        '    let mut errno = EINTR as i32;\n    while errno == EINTR as i32 {\n'
        '        if os.getrandom(&mut []) >= 0 {\n            return 1;\n        }\n        errno = os.errno();\n    }',
        'the probe retries errno 4 like the fill loops'),
    'cached-fd-overrides-getrandom': (
        'if caches.has_getrandom != 0 {', 'if caches.has_getrandom != 0 && caches.fd == UNINIT {',
        'a cached descriptor selects the device path although getrandom is available'),
    'open-retries-eagain': (
        'if status != EINTR {\n            return Err(status);',
        'if status != EINTR && status != 11 {\n            return Err(status);',
        'both open loops retry errno 11 as well as 4'),
    'adapter-nonzero-status-seed': (
        '_ => EntropyOutcome::Unavailable,', '_ => EntropyOutcome::Seed(seed),',
        'the adapter returns the buffer whatever the status'),
    'adapter-seed-discarded': (
        '0 => EntropyOutcome::Seed(seed),', '0 => EntropyOutcome::Seed([0; SEED_BYTES]),',
        'the adapter returns a zero seed instead of the filled buffer'),
}


def need(value, message):
    if not value:
        raise SystemExit('verify: ' + message)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run(command, cwd, check=True):
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    if check:
        need(result.returncode == 0, ' '.join(command) + ' failed:\n' + result.stdout[-4000:] + result.stderr[-4000:])
    return result


def passed(output):
    """`test result` counts per test binary, in cargo's order."""
    return [tuple(int(n) for n in m) for m in re.findall(r'test result: \w+\. (\d+) passed; (\d+) failed', output)]


def cargo_tests(profile):
    command = ['cargo', TOOLCHAIN, 'test', '--offline', '--locked']
    if profile == 'release':
        command.append('--release')
    out = run(command + ['--manifest-path', str(CRATE / 'Cargo.toml')], ROOT)
    text = out.stdout + out.stderr
    names = sorted(re.findall(r'^test (\S+) \.\.\. ok$', text, re.M))
    return {'test_results': passed(text), 'tests_ok': names}


def mutants():
    if SCRATCH.exists():
        shutil.rmtree(SCRATCH)
    shutil.copytree(CRATE, SCRATCH, ignore=shutil.ignore_patterns('target'))
    manifest = (SCRATCH / 'Cargo.toml').read_text()
    # Path dependencies are relative to src/; the scratch copy lives in work/.
    (SCRATCH / 'Cargo.toml').write_text(manifest.replace('path = "../', 'path = "%s/src/' % ROOT))
    composition = SCRATCH / 'tests/reseed_composition.rs'
    text = composition.read_text()
    need(text.count('"../../node115-rng-buffer-selection/') == 1, 'composition include path')
    composition.write_text(text.replace('"../../node115-rng-buffer-selection/', '"%s/src/node115-rng-buffer-selection/' % ROOT))
    original = (CRATE / 'src/lib.rs').read_text()
    results = {}
    for name, (old, new, meaning) in MUTANTS.items():
        need(original.count(old) == 1, 'mutant anchor %s occurs %d times' % (name, original.count(old)))
        (SCRATCH / 'src/lib.rs').write_text(original.replace(old, new))
        # One test thread: with parallel tests, libtest's `test X ... FAILED`
        # and another test's println! can share a line, which dropped rows.
        out = run(['cargo', TOOLCHAIN, 'test', '--offline', '--locked', '--no-fail-fast',
                   '--test', 'target_vectors', '--test', 'reseed_composition', '--',
                   '--exact', '--nocapture', '--test-threads=1', *REPLAYS], SCRATCH, check=False)
        text = out.stdout + out.stderr
        need('running 2 tests' in text and 'running 1 test\n' in text,
             'mutant %s did not build and run:\n%s' % (name, text[-3000:]))
        # Unanchored: each test's first MISMATCH follows `test X ... ` on its line.
        rows = sorted(set(re.findall(r'MISMATCH (\S+) ', text)))
        need(out.returncode != 0 and rows, 'mutant %s was not detected' % name)
        results[name] = {'models': meaning, 'failing_rows': rows}
    shutil.rmtree(SCRATCH)
    return results


EXPECTED_README_MD_SHA256 = 'd25392233cc07d5c1382ff5845c0be8f54192eff0c07af96ddf62f6e8a9b1258'

def readme_md_exact_mismatch(value):
    import hashlib
    return None if hashlib.sha256(value).hexdigest() == EXPECTED_README_MD_SHA256 else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md', 'rb').read()):
        raise AssertionError('README.md exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    # tools/x86_115.load_image authenticates the ELF SHA-256 before any row.
    emulation = run([sys.executable, '-B', str(EMULATION / 'verify.py')], ROOT)
    emulated = json.loads(emulation.stdout.strip().splitlines()[-1])
    run([sys.executable, '-B', str(RESEED / 'verify.py')], ROOT)
    reseed_rows = [line for line in RESEED_ROWS.read_text().splitlines() if not line.startswith('#')]
    need(len(reseed_rows) == 127, 'reseed row count')
    rows = VECTORS.read_text().splitlines()[1:]
    need(len(rows) == emulated['cases'] == 61, 'row count')
    rustc = run(['rustc', TOOLCHAIN, '-vV'], ROOT).stdout
    result = {
        'target_sha256': SHA256,
        'provider_fde': ['0x17718f0', '0x1771bdc'],
        'vectors': {'path': str(VECTORS.relative_to(ROOT)), 'sha256': sha256(VECTORS), 'rows': len(rows),
                    'emulation_executed_instructions': emulated['executed'],
                    'emulation_instructions': emulated['instructions']},
        'reseed_rows': {'path': str(RESEED_ROWS.relative_to(ROOT)), 'sha256': sha256(RESEED_ROWS),
                        'rows': len(reseed_rows)},
        'sources_sha256': {name: sha256(CRATE / name) for name in SOURCES},
        'rustc': rustc.splitlines()[0],
        'debug': cargo_tests('debug'),
        'release': cargo_tests('release'),
        'compiled_mutants': mutants(),
        'captured_binary_executed': False,
        'limits': 'Import bodies are scripted; kernel, libc, device behaviour, real concurrency '
                  'and entropy quality are not established. The comparison is behavioural on '
                  'interpreted target rows, not a compiled-byte match.',
    }
    for profile in ('debug', 'release'):
        need(all(failed == 0 for _, failed in result[profile]['test_results']), profile + ' failures')
        need(set(REPLAYS) <= set(result[profile]['tests_ok']), profile + ' replay tests')
    text = json.dumps(result, indent=2, sort_keys=True) + '\n'
    if args.write:
        (P / 'verification.json').write_text(text)
    else:
        need((P / 'verification.json').read_text() == text, 'verification.json drift')
    print(json.dumps({'rows': len(rows), 'debug': result['debug']['test_results'],
                      'release': result['release']['test_results'],
                      'mutants': {k: len(v['failing_rows']) for k, v in result['compiled_mutants'].items()}}))


if __name__ == '__main__':
    main()
