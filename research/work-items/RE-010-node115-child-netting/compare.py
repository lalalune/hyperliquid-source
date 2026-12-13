#!/usr/bin/env python3
"""Compare the Rust position projection with the existing #115 instruction interpreter."""
from collections import Counter
from hashlib import sha256
from itertools import chain
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import risk_position_update115 as target

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def reference(machine, case):
    kind, amount, fields, reports, detail = machine.run(case)
    if kind == 'panic' and detail != target.panic_args(target.LOC_QUOT):
        raise ValueError((case.name, detail))
    return ' '.join(map(str, (kind, '-' if amount is None else amount, *fields, *reports)))


def compare(cases, expected, observed):
    if len(expected) != len(observed):
        raise ValueError('count')
    for case, want, got in zip(cases, expected, observed, strict=True):
        if want != got:
            raise ValueError((case.name, case.args, want, got))


def main():
    image = target.load_image(expected=SHA)
    start, end, decoded = target.decode_function(image)
    if (start, end, len(decoded)) != (0x448bc30, 0x448c925, 804):
        raise ValueError('position body')
    machine = target.Harness(image)
    cases = list(chain(target.named_cases(), target.grid_cases(), target.vector_cases(9000)))
    inputs = ''.join(' '.join(map(str, row.args)) + '\n' for row in cases)
    expected = [reference(machine, case) for case in cases]
    print(SHA, hex(start), hex(end), len(cases), 'cases')
    print(dict(Counter(row.split()[0] for row in expected)))
    print('input sha256', sha256(inputs.encode()).hexdigest())
    print('expected sha256', sha256(('\n'.join(expected)+'\n').encode()).hexdigest())
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as directory:
        probe = Path(directory) / 'position'
        for profile in ('0', '3'):
            subprocess.run(['rustc', '+1.95.0', '--edition=2021', '-Copt-level=' + profile,
                            '-o', probe, HERE / 'position_probe.rs'], check=True)
            raw = subprocess.check_output([probe], input=inputs.encode())
            print('opt-level', profile, 'observed sha256', sha256(raw).hexdigest())
            compare(cases, expected, raw.decode().splitlines())
    # Corrupt one result word in each column and one reporting location.
    for column in range(12):
        changed = expected.copy()
        i = next(i for i, row in enumerate(expected) if len(row.split()) > column)
        row = expected[i].split()
        row[column] = 'err' if column == 0 else str(int(row[column]) ^ 1)
        changed[i] = ' '.join(row)
        try:
            compare(cases, expected, changed)
        except ValueError:
            continue
        raise ValueError(('missed control', column))
    print('Both profiles agree on outcome, balance, nine fields and ordered reports.')
    print('12 corrupted output columns detected')


if __name__ == '__main__':
    main()
