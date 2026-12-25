"""Recover the three frozen compiler inputs for #3910 before the word and clock changes."""
from hashlib import sha256
from pathlib import Path
import os
import subprocess
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
PUBLISH = 'src/node115-db/src/db_home/publish.rs'
FILES = (PUBLISH, 'src/node115-db/Cargo.toml', 'src/node115-db/Cargo.lock')


def pins(name):
    return {key: value for value, key in (line.split('  ', 1)
            for line in (HERE / name).read_text().splitlines())}


BEFORE = pins('BEFORE.sha256')
AFTER = pins('SOURCES.sha256')


def original(key, content):
    """Reverse only a known postimage and authenticate the resulting historical bytes."""
    if key not in FILES:
        raise ValueError('unknown staging input')
    current = sha256(content).hexdigest()
    if current == BEFORE[key]:
        return content
    if current != AFTER[key]:
        raise ValueError('unexpected staging input ' + key)
    groups = (HERE / 'publication.patch').read_bytes().split(b'diff --git ')[1:]
    hunk, = [g for g in groups if g.startswith(f'a/{key} b/{key}\n'.encode())]
    with TemporaryDirectory() as scratch:
        path = Path(scratch) / key
        path.parent.mkdir(parents=True)
        path.write_bytes(content)
        subprocess.run(['git', 'apply', '--no-index', '--reverse', '--unidiff-zero'],
                       input=b'diff --git ' + hunk, cwd=scratch, check=True,
                       env=dict(os.environ, GIT_CEILING_DIRECTORIES=str(Path(scratch).parent)))
        prior = path.read_bytes()
    if sha256(prior).hexdigest() != BEFORE[key]:
        raise ValueError('staging preimage mismatch ' + key)
    return prior


def restore_staging(root):
    """Earlier packet graphs contain different subsets of these files."""
    for key in FILES:
        path = root / key
        if not path.exists():
            continue
        content = path.read_bytes()
        if sha256(content).hexdigest() != AFTER[key]:
            continue  # Earlier revisions get checked against their own manifests.
        if path.resolve() != root.resolve() / key or path.stat().st_nlink != 1:
            raise ValueError('expected a private copy of ' + key)
        path.write_bytes(original(key, content))
