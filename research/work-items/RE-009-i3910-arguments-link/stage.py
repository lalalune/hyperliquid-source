"""Materialize only the pinned checkout projection in new private directories."""
import argparse
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-i3910-staging-word'))
from staging_source import restore_staging
OWNERS = ('src/node115-db/src/owned_db_home.rs', 'src/node115-db/src/owned_db_home/directory.rs')
TEST = 'src/node115-db/tests/shared_registration.rs'
REGISTRY = 'src/node115-base/src/registration.rs'
BLOCK_CONTENTS = 'src/node115-db/src/block_reader/block_contents.rs'


ARGUMENT_FILES = {
    'src/node115-base/src/build_mode.rs':
        'e3f0ae20884d1a2477ee8ff8a3a2845205a495bf9281f59aa3f9211e3d9ad48d',
    'src/node115-base/src/runtime_utils.rs':
        'e363ab2c059a7fa466b1eac4407d09eb13c6fc86b674a53d93a8a4204210ce82',
    'src/node115-db/src/db_home/publish.rs':
        'afdda10b1f18bce34e67fe48d415828c7f70dc04257d7cb94f6c47a89a2ea588',
    'src/node115-db/src/owned_db_home/directory.rs':
        '8af7bd9f1148e2f1d3a33975b1a1a129b318da4fbb651e228dceedd739265e53',
}


def restore_arguments(root):
    restore_staging(root)
    # The marker graph contains only three of the four files. Patch only the
    # exact known postimages, in a disposable projection of the linked source.
    hunks = (HERE / 'argument-owner.patch').read_bytes().split(b'diff --git ')[1:]
    restored = set()
    for hunk in hunks:
        key = hunk.split(b' b/', 1)[1].splitlines()[0].decode()
        path = root / key
        if not path.exists() or sha256(path.read_bytes()).hexdigest() != ARGUMENT_FILES[key]:
            continue
        if path.is_symlink() or path.resolve() != root.resolve() / key:
            raise ValueError('not a private copy ' + key)
        subprocess.run(['patch', '--batch', '--fuzz=0', '-s', '-p1', '-R'],
                       input=b'diff --git ' + hunk, cwd=root, check=True)
        restored.add(key)
    return restored


def patch(folder, name, reverse=False):
    subprocess.run(['patch', '--batch', '--fuzz=0', '-s', '-p1', '-R' if reverse else '-N'],
                   input=(HERE / name).read_bytes(), cwd=folder, check=True)


def restore_block_contents(root, pins):
    # Four linked comparisons pin the same pre-LZ4 block reader.
    if BLOCK_CONTENTS not in pins:
        return
    path = root / BLOCK_CONTENTS
    lz4 = '1145176b38670dbd4ba04aaaf25be3b8e62092127d554cbb1450e87027d5ed16'
    codecs = 'dba8067091cf0b6a571cc00a1bfe55878baece39f0b891bc07ef3645aabb3e50'
    current = sha256(path.read_bytes()).hexdigest()
    table = 'ef41e3cb4069d925670bdffa97454c75a9e82b585d7913d2a695759694e5de55'
    if current not in (lz4, codecs, table):
        return
    if path.resolve() != root.resolve() / BLOCK_CONTENTS or path.stat().st_nlink != 1:
        raise ValueError('not a private copy ' + BLOCK_CONTENTS)
    if current == table:
        patch(root, 'table-reader.patch', reverse=True)
        current = sha256(path.read_bytes()).hexdigest()
        if current != codecs:
            raise ValueError('unexpected table reader preimage')
    if current == codecs:
        patch(root, 'codec-reader.patch', reverse=True)
        if sha256(path.read_bytes()).hexdigest() != lz4:
            raise ValueError('unexpected codec reader preimage')
    patch(root, 'lz4-reader.patch', reverse=True)
    if sha256(path.read_bytes()).hexdigest() != pins[BLOCK_CONTENTS]:
        raise ValueError('unexpected reader preimage')


def stage(root, out, force=False):
    manifest = HERE / 'INPUTS.sha256'
    if force:
        manifest = root / 'research/work-items/RE-009-i3910-arguments-force/INPUTS.sha256'
        if sha256(manifest.read_bytes()).hexdigest() != 'b18bf6fa3a8ba84dac2b2ed7b5c331f6f9a9ba9666c157f505189b57c79b3703':
            raise ValueError('unexpected force manifest')
    pins = {line.split('  ')[1]: line.split('  ')[0] for line in manifest.read_text().splitlines()}
    if len(pins) != (529 if force else 552):
        raise ValueError('incomplete manifest')
    old = out if force else out / 'historical'
    old.mkdir(parents=True)
    for key in pins:
        (old / key).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / key, old / key)
    restore_block_contents(old, pins)
    restored = restore_arguments(old)
    # This historical layout comparison predates the integrated node's
    # byte lock. Reverse that change only on the exact known postimage.
    if sha256((old / REGISTRY).read_bytes()).hexdigest() == '3cdc4a8ad20f2cd0b6250d6350722d7e6736f6cebea4a2f897026f97cec2acd4':
        patch(old, 'registration.patch', reverse=True)
    current = {key: (old / key).read_bytes() for key in OWNERS}
    if any(sha256((old / k).read_bytes()).hexdigest() != pins[k] for k in OWNERS):
        # The integrated checkout may already carry the two behavior changes.
        # Reverse only inside this scratch tree and require every historical digest.
        (old / TEST).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / TEST, old / TEST)
        patch(old, 'behavior.patch', reverse=True)
        if (old / TEST).exists():
            raise ValueError('unexpected test preimage')
    for key, want in pins.items():
        if sha256((old / key).read_bytes()).hexdigest() != want:
            raise ValueError('source changed ' + key)
    print('PASS pinned historical files', len(pins))
    if force:
        elf = Path('artifacts/node/115/hl-node')
        (old / elf).parent.mkdir(parents=True, exist_ok=True)
        (old / elf).symlink_to(root / elf)
        return
    src = out / 'behavior'
    shutil.copytree(old / 'src', src / 'src')
    patch(src, 'behavior.patch')
    if (root / TEST).exists():
        for key in (*OWNERS, TEST):
            expected = current[key] if key in restored else (root / key).read_bytes()
            if expected != (src / key).read_bytes():
                raise ValueError('behavior patch differs from checkout ' + key)
        print('PASS behavior matches checkout before argument changes', len(restored))
    shutil.copytree(src / 'src', out / 'layout/src')
    patch(out / 'layout', 'layout.patch')
    shutil.copyfile(src / TEST, old / TEST)
    print('PASS applied independent behavior and compiler-layout changes')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('out', type=Path)
    parser.add_argument('--force', action='store_true', help='stage the original 529-input force replay only')
    args = parser.parse_args()
    stage(args.root.resolve(), args.out.resolve(), args.force)
