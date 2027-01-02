"""Restore only the frozen pre-change inputs of the #3910 compiler comparisons."""
import argparse
from hashlib import sha256
from pathlib import Path
import shutil
import os
import subprocess
import sys

HERE = Path(__file__).resolve().parent
W = HERE.parent
ROOT = W.parents[1]
sys.path.insert(0, str(W / 'RE-009-i3910-arguments-link'))
from stage import ARGUMENT_FILES, BLOCK_CONTENTS, REGISTRY, restore_arguments, restore_block_contents
from staging_source import FILES as STAGING_FILES, restore_staging


COUNTS = {'spec35': 169, 'liner35': 176, 'position35': 16, 'body-link': 178,
          'context35': 12, 'twin35': 11, 'archive-dir32': 97, 'buf36': 16, 'scalar36': 16,
          'archive-admission': 3}
# The later classifiers accept more inputs. Recreate the exact sources used
# by the earlier experiments so neither replay depends on the active version.
CHECKERS = {
    'src/node115-db/archive-block/checked.rs':
        '07c2088aa5b28b63ecb0cb7e00cb450e9c20389e640ebe44f04678ae5c9368ca',
    'src/node115-db/archive-block/transaction.rs':
        '122f795950dd961bb7b106478d5789ce17c885aadddb56c0a02f4d080875819c',
    'src/node115-db/archive-block/tests/admission.rs':
        '793ba2883e4bcbc8c7d416a5ab21c6d467dfe636c0a2c28abd43a227eec5db67',
    'tests/test_exact_copy_registration_115.py':
        'fe08d7ee800f9280f787808bdbe78ac3276a55d4a40e3f76d87e55918f8df5e9',
    'research/work-items/RE-009-i3910-storage-reference-check/verify.py':
        '46e549f232da51e77101bf3f6131d2d980101bd3c7390b15544ee7af725107d4',
    'research/work-items/RE-001-node115-exact-copy-registration/search.py':
        '2339b35be73e06baaa816b3bbabcd4b404ff7ea4ae95439d9e25a8079c2f72ee',
}


def restore_checkers(out, pins):
    groups = (HERE / 'comparison.patch').read_bytes().split(b'diff --git ')[1:]
    for key, newer in CHECKERS.items():
        if key not in pins:
            continue
        path = out / key
        current = sha256(path.read_bytes()).hexdigest()
        if current == pins[key]:
            continue
        if current != newer or path.resolve() != out / key or path.stat().st_nlink != 1:
            raise ValueError('unrecognized comparison source ' + key)
        group, = [g for g in groups if g.startswith(f'a/{key} b/{key}\n'.encode())]
        subprocess.run(['git', 'apply', '--reverse', '--no-index', '--unidiff-zero'],
                       input=b'diff --git ' + group, cwd=out, check=True,
                       env=dict(os.environ, GIT_CEILING_DIRECTORIES=str(out.parent)))


def saved_inputs(label, out):
    package = W / ('RE-009-i3910-' + label)
    manifest = package / ('inputs.sha256' if label in ('spec35', 'body-link', 'archive-dir32') else 'INPUTS.sha256')
    pins = {key: value for value, key in (x.split('  ', 1) for x in manifest.read_text().splitlines())}
    if len(pins) != COUNTS[label]:
        raise ValueError('incomplete inputs')
    # Work in a new, private root. Borrow unmodified trees read-only and
    # materialize real files at every path the historical patch may edit.
    out.mkdir(parents=True)
    for name in ('tools', 'artifacts'):
        (out / name).symlink_to(ROOT / name)
    files = set(ARGUMENT_FILES) | set(STAGING_FILES) | {REGISTRY} | (CHECKERS.keys() & pins.keys())
    if BLOCK_CONTENTS in pins:
        files.add(BLOCK_CONTENTS)
    if not any(k.startswith('research/') for k in CHECKERS.keys() & pins.keys()):
        (out / 'research').symlink_to(ROOT / 'research')
    folders = {p for name in files for p in Path(name).parents if p != Path('.')}
    needed = {Path(k).parts[2] for k in pins if k.startswith('research/work-items/')} | {package.name}
    for folder in sorted(folders):
        (out / folder).mkdir()
        for source in sorted((ROOT / folder).iterdir()):
            if folder == Path('tests') and source.name != 'test_exact_copy_registration_115.py':
                continue
            if folder == Path('research/work-items') and source.name not in needed:
                continue
            key = source.relative_to(ROOT)
            if key.as_posix() in files:
                shutil.copyfile(source, out / key)
            elif key not in folders and key.name != 'target':
                (out / key).symlink_to(source)
    restore_block_contents(out, pins)
    restore_checkers(out, pins)
    if label in ('spec35', 'liner35', 'position35'):
        restore_arguments(out)
    elif label == 'body-link':
        restore_staging(out)
    if label == 'liner35':
        # The first link kept this attribute. Exact pin below, including whitespace.
        r = out / REGISTRY
        pattern = '#[cfg(feature = "tokio-supervision")]\nfn names()'
        r.write_text(r.read_text().replace(pattern, pattern.replace('fn names()', '#[inline(always)]\nfn names()')))
    for key, expected in pins.items():
        if sha256((out / key).read_bytes()).hexdigest() != expected:
            raise ValueError('changed input ' + key)
    print('PASS', label, len(pins), 'original input hashes')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('label', choices=COUNTS)
    parser.add_argument('out', type=Path)
    args = parser.parse_args()
    saved_inputs(args.label, args.out.resolve())
