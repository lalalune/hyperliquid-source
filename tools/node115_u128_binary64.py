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

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-u128-binary64'
SOURCE = ROOT / 'src/node115-u128-binary64'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x63f00d0, 0x63f0154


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
    (output / 'inputs.tsv').write_bytes(inputs)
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
        (output / f'actual-o{opt}.tsv').write_bytes(result.stdout)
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
        mutant.write_text(original.replace(old, new))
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
    (output / 'results.json').write_text(_exact_json_text(report, indent=2) + '\n')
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
