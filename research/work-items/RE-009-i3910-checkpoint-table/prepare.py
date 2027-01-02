"""Unpack the standalone comparison and retain the historical snapshot inputs."""
import csv
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
CRATE = Path('src/node115-db/checkpoint-hash')
SRC = CRATE / 'lib.rs'
WI = Path('research/work-items')
AUDIT = WI / 'RE-009-i3910-checkpoint-audit'
PIN = WI / 'RE-009-i3910-relocation-review/snapshot-inputs.sha256'
BEFORE = 'c52cb6bfe729893192b8f0a2f319d052e99e30a9cd50589ef779f6f91f155585'
AFTER = '10db5ebda0d806fea0cbf3d845c9dc2bca48447cc4de6ef18301b1b3be19b588'


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def hashes(original):
    return sha256(original.read_bytes()).hexdigest()


def check_inputs(old):
    # The older relocation packet pins the full crate including its reader.
    entries = PIN.read_text().splitlines()
    require(len(entries) == 28, 'snapshot input set')
    for line in entries:
        expected, path = line.split()
        require(hashes(old / path) == expected, path)
    print(f'{len(entries)} original snapshot input hashes verified')


def prepare(dest, source):
    dest.mkdir()
    before = hashes(source) == BEFORE
    require(before or hashes(source) == AFTER, 'reader revision')
    a, b = (('before', 'after') if before else ('after', 'before'))
    (dest / a).write_bytes(source.read_bytes())
    subprocess.run(['patch', '-s', '-F0', '-p0', '-N' if before else '-R', '-o', b, a,
                    str(HERE / 'code.patch')], cwd=dest, check=True)
    for name, expected in [('before', BEFORE), ('after', AFTER)]:
        root = dest / (name + '-tree')
        (root / CRATE).mkdir(parents=True)
        # Only the source under test differs. Keep all sibling dependencies
        # and manifests available at their original relative paths.
        for directory in [Path('src'), CRATE.parent, CRATE]:
            for path in sorted(directory.iterdir()):
                if path in (CRATE.parent, CRATE, SRC) or path.name == 'target':
                    continue
                (root / path).symlink_to(path.resolve())
        (root / 'research').symlink_to(Path('research').resolve())
        (root / SRC).write_bytes((dest / name).read_bytes())
        require(hashes(root / SRC) == expected, name)
    require(hashes(AUDIT / 'vectors.tsv') ==
            'f9d1f0e97bee13f18c1b7f79234b039e2bfeb5c092d918fbb2c6d86f844b936c', 'audit inputs')
    (dest / 'vectors.tsv').write_bytes((AUDIT / 'vectors.tsv').read_bytes())
    (dest / 'compare_table.rs').write_bytes((HERE / 'compare_table.rs').read_bytes())


def rows(path):
    return list(csv.DictReader(path.read_text().splitlines(), delimiter='\t'))


def validate():
    cases, old, new = map(rows, [AUDIT / 'vectors.tsv', HERE / 'before.tsv', HERE / 'after.tsv'])
    require(len(cases) == len(old) == len(new) == 78, 'case count')
    for case, prev, curr in zip(cases, old, new):
        for key in ['label', 'table']:
            require(case[key] == prev[key] == curr[key], key)
        label = case['label']
        require(curr['equal'] == 'true', label)
        require(int(curr['elements']) == int(case['expected'] != '-'), label)
        if label in ('code-text-upper', 'bad-prefix', 'upper'):
            require(prev['equal'] == 'false' and prev['elements'] == '1', label)
            require(curr['first32'] == '00' * 32 and prev['first32'] != curr['first32'], label)
        else:
            require(prev == curr, label)
    print('LtHash results checked: 75/78 before, 78/78 after')


if __name__ == '__main__':
    folder = Path(sys.argv[1]).resolve()
    prepare(folder, Path(sys.argv[2]) if len(sys.argv) > 2 else SRC)
    validate()
    check_inputs(folder / 'before-tree')
