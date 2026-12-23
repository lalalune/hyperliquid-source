#!/usr/bin/env python3
"""Select the test files a pull request affects, transitively.

CI runs, on one runner, the test files a PR changes and those that load
a tool or test helper it changes. Loading is transitive: a test that
imports a helper which imports the changed tool loads that tool, and a
test that imports a tool which imports the changed tool does too. The
old workflow grepped only ``tests/test*.py`` for the changed module's
name, so neither chain was selected -- e.g. a change to
``tools/byte_progress.py`` never selected the tests that reach it only
through ``tests/info_api_drop_checks.py`` or
``tests/registered_owner.py``, and the breakage surfaced on main
instead of on the PR.

A file references a module the same way the old grep recognised: an
``import``/``from`` line naming it, or a ``<name>.py`` path spelling
(subprocess and path-based loaders). Selection is the closure of that
relation over ``tools/*.py`` and ``tests/*.py``, seeded with every
changed Python file under those directories -- a deleted module still
seeds, so its remaining importers are selected and fail on the PR --
plus every changed test file that still exists.
"""
import argparse
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
_IMPORT_LINE = re.compile(r'\b(?:import|from)\b([^\n;]*)')
_PY_SPELLING = re.compile(r'\b([A-Za-z_]\w*)\.py\b')
_IDENTIFIER = re.compile(r'[A-Za-z_]\w*')


def _is_test(path):
    return path.parent.name == 'tests' and re.match(
        r'[Tt]est.*\.py\Z', path.name) is not None


def referenced_names(text):
    """Module names one file loads, by import line or ``<name>.py``."""
    names = set(_PY_SPELLING.findall(text))
    for segment in _IMPORT_LINE.findall(text):
        names.update(_IDENTIFIER.findall(segment))
    return names


def select(root, changed):
    """Sorted ``tests/<name>`` paths affected by the changed paths."""
    root = Path(root)
    inventory = sorted(
        path for directory in ('tools', 'tests')
        for path in (root / directory).glob('*.py') if path.is_file())
    seeds = set()
    selected = set()
    for entry in changed:
        path = Path(entry)
        if path.suffix != '.py' or path.parent.name not in ('tools', 'tests'):
            continue
        seeds.add(path.stem)
        if _is_test(path) and (root / path).is_file():
            selected.add(path.as_posix())
    # Reverse edges: module name -> files that reference it. A changed
    # or deleted module seeds by name even when it is not on disk.
    importers = {}
    for path in inventory:
        text = path.read_text(encoding='utf-8', errors='replace')
        for name in referenced_names(text):
            importers.setdefault(name, set()).add(path)
    affected = set(seeds)
    queue = list(seeds)
    while queue:
        name = queue.pop()
        for path in importers.get(name, ()):
            if _is_test(path):
                selected.add(path.relative_to(root).as_posix())
            if path.stem not in affected:
                affected.add(path.stem)
                queue.append(path.stem)
    return sorted(selected)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('changed', nargs='*',
                        help='changed paths, as git diff --name-only prints them')
    args = parser.parse_args(argv)
    for path in select(args.root, args.changed):
        print(path)
    return 0


if __name__ == '__main__':
    sys.exit(main())
