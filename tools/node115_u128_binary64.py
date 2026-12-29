#!/usr/bin/env python3
"""Verify and build the migrated, target-bound u128-to-binary64 projection."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import subprocess

from elf_index import sections
from fde_extents import eh_frame_records
import os
import tempfile


def _atomic_write_text(path, data, **kwargs):
    """Write text via a same-directory temp file + os.replace.

    Path.write_text truncates the destination in place first, so a crash,
    kill or disk-full mid-write destroys the previous evidence file and
    leaves a partial one behind. This keeps the old file intact until the
    new content is complete, then swaps it in atomically.
    """
    fd, temporary = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", **kwargs) as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return len(data)


def _atomic_write_bytes(path, data):
    """Bytes twin of _atomic_write_text (see its docstring)."""
    fd, temporary = tempfile.mkstemp(
        dir=str(path.parent), prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            mode = os.stat(path).st_mode & 0o777
        except OSError:
            mode = 0o644
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    return len(data)

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-u128-binary64'
SOURCE = ROOT / 'src/node115-u128-binary64'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x63f00d0, 0x63f0154


def digest(data):
    if type(data) is not bytes:
        raise ValueError('Digest input must be exact bytes')
    return hashlib.sha256(data).hexdigest()


def _validate_record(record):
    # JSON numbers decode as float when written with a fraction/exponent, and
    # float/bool values compare equal to the exact qword addresses below
    # (e.g. 104792272.0 == START).  The frozen #115 evidence is integer
    # addresses/offsets, so reject any non-exact-int alias before comparing.
    if type(record) is not dict:
        raise ValueError('Migration record must be an exact dict')
    for field in ('start', 'end', 'file_offset', 'historical_target_start'):
        value = record.get(field)
        if type(value) is not int or not 0 <= value < 1 << 64:
            raise ValueError(f'Migration record {field} must be an exact u64 int')
    fde = record.get('fde')
    if type(fde) is not dict:
        raise ValueError('Migration record fde must be an exact dict')
    for field in ('fde', 'cie', 'start', 'end'):
        value = fde.get(field)
        if type(value) is not int or not 0 <= value < 1 << 64:
            raise ValueError(f'Migration record fde.{field} must be an exact u64 int')
    if fde.get('lsda') is not None:
        raise ValueError('Migration record fde.lsda must be None')
    for field in ('target_sha256', 'body_sha256', 'inputs_sha256', 'expected_sha256'):
        if type(record.get(field)) is not str:
            raise ValueError(f'Migration record {field} must be an exact str')
    if record['target_sha256'] != SHA:
        raise ValueError('Migration record target_sha256 changed')
    if type(record.get('raw_equal')) is not bool:
        raise ValueError('Migration record raw_equal must be an exact bool')
    if type(record.get('normalization_masks')) is not list or record['normalization_masks']:
        raise ValueError('Migration record normalization_masks must be an exact empty list')


def verify():
    data = TARGET.read_bytes()
    if digest(data) != SHA:
        raise ValueError('Node #115 digest mismatch')
    record = json.loads((PACKET / 'records.json').read_text())
    _validate_record(record)
    if (record['start'], record['end']) != (START, END):
        raise ValueError('Migration bounds changed')
    _, fdes = eh_frame_records(data)
    matches = [f for f in fdes if f['start'] == START and f['end'] == END]
    if len(matches) != 1 or matches[0] != record['fde']:
        raise ValueError('Exact FDE changed')
    mapped = [s for s in sections(data) if s['flags'] & 4 and s['type'] != 8
              and s['address'] <= START and END <= s['address'] + s['size']]
    if len(mapped) != 1:
        raise ValueError('Ambiguous executable mapping')
    offset = mapped[0]['offset'] + START - mapped[0]['address']
    body = data[offset:offset + END - START]
    if body != (PACKET / 'official-body.bin').read_bytes() or digest(body) != record['body_sha256']:
        raise ValueError('Full body correspondence changed')
    for name, key in [('inputs.tsv.gz', 'inputs_sha256'), ('expected.tsv.gz', 'expected_sha256')]:
        if digest((PACKET / name).read_bytes()) != record[key]:
            raise ValueError('Frozen corpus changed')
    return record


def build(output):
    record = verify()
    output = Path(output).resolve()
    if output.exists():
        raise ValueError('Use a new output directory')
    output.mkdir(parents=True)
    rustc = subprocess.check_output(['rustup', 'which', '--toolchain', '1.95.0', 'rustc'], text=True).strip()
    version = subprocess.check_output([rustc, '-vV'], text=True)
    inputs = gzip.decompress((PACKET / 'inputs.tsv.gz').read_bytes())
    expected = gzip.decompress((PACKET / 'expected.tsv.gz').read_bytes())
    _atomic_write_bytes(output / 'inputs.tsv', inputs)
    runs = []
    for opt in ('0', '3'):
        lib, client = output / f'lib-o{opt}.rlib', output / f'client-o{opt}'
        subprocess.run([rustc, '--edition=2021', '--crate-name', 'node115_u128_binary64',
                        '--crate-type', 'rlib', '-C', f'opt-level={opt}', '-D', 'warnings',
                        str(SOURCE / 'lib.rs'), '-o', str(lib)], check=True)
        subprocess.run([rustc, '--edition=2021', '-C', f'opt-level={opt}', '-D', 'warnings',
                        str(SOURCE / 'input_only_driver.rs'), '--extern', f'node115_u128_binary64={lib}',
                        '-o', str(client)], check=True)
        result = subprocess.run([str(client), str(output / 'inputs.tsv')], capture_output=True, check=True)
        _atomic_write_bytes(output / f'actual-o{opt}.tsv', result.stdout)
        if result.stdout != expected:
            raise ValueError('Compiled Rust differs from the frozen oracle')
        runs.append({'opt_level': opt, 'cases': len(inputs.splitlines()), 'equal': True})
    controls = []
    original = (SOURCE / 'lib.rs').read_text()
    for name, old, new in [('exponent-bias', '+ 1023', '+ 1022'),
                           ('tie-parity', 'significand & 1 != 0', 'significand & 1 == 0')]:
        if original.count(old) != 1:
            raise ValueError('Mutation source anchor changed')
        mutant = output / f'{name}.rs'
        _atomic_write_text(mutant, original.replace(old, new))
        lib, client = output / f'lib-{name}.rlib', output / f'{name}-client'
        subprocess.run([rustc, '--edition=2021', '--crate-name', 'node115_u128_binary64',
                        '--crate-type', 'rlib', '-C', 'opt-level=3', '-D', 'warnings',
                        str(mutant), '-o', str(lib)], check=True)
        subprocess.run([rustc, '--edition=2021', '-C', 'opt-level=3', '-D', 'warnings',
                        str(SOURCE / 'input_only_driver.rs'), '--extern', f'node115_u128_binary64={lib}',
                        '-o', str(client)], check=True)
        result = subprocess.run([str(client), str(output / 'inputs.tsv')], capture_output=True, check=True)
        mismatches = sum(a != b for a, b in zip(result.stdout.splitlines(), expected.splitlines()))
        if len(result.stdout.splitlines()) != len(expected.splitlines()) or not mismatches:
            raise ValueError('Compiled source corruption escaped')
        controls.append({'name': name, 'mismatches': mismatches, 'rejected': True})
    report = {'target_sha256': SHA, 'target_body_sha256': record['body_sha256'],
              'compiler': version, 'runs': runs, 'compiled_controls': controls, 'captured_node_executed': False,
              'rust_source_sha256': digest((SOURCE / 'lib.rs').read_bytes())}
    _atomic_write_text(output / 'results.json', json.dumps(report, indent=2) + '\n')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    parser.add_argument('--build-dir', type=Path)
    args = parser.parse_args()
    result = build(args.build_dir) if args.build_dir else verify()
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
