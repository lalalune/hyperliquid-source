#!/usr/bin/env python3
"""Print a verified, release-specific Ghidra import command; do not launch it."""
import argparse
import json
import os
import re
from pathlib import Path
import shlex

from artifacts import ROOT, check, manifest_item
from doctor import locate_ghidra

# Path() itself is PosixPath/WindowsPath depending on the host, so
# the exact concrete type is captured once instead of naming Path.
_PATH_TYPE = type(Path())


def _exact_path(value, label):
    # The plan is a shell command naming these paths: a non-path
    # spelling (None, 123, b'/bin/x') rendered literally as the
    # import target/project/log, and a str/Path subclass can spell
    # a different path through __str__ than the one it holds, the
    # same lying-spelling gap the exact-str name gate below closes.
    # Identity, not isinstance: only an exact host Path or a
    # non-empty exact str names the path the plan claims to use.
    if type(value) is _PATH_TYPE or (type(value) is str and value):
        return value
    raise ValueError(f'{label} must be an exact Path/str path: {value!r}')


def render_import_plan(ghidra, project_dir, name, binary, log, *, windows):
    """Print for the native host shell; the plan itself launches nothing."""
    # The project name is one analyzeHeadless argument identifying the
    # project inside project_dir: a separator, a leading dash (an option
    # spelling) or control characters would name a different project than
    # the one the plan claims to create.
    if type(name) is not str or re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]*', name) is None:
        raise ValueError(f'Invalid Ghidra project name: {name!r}')
    # windows selects the host shell and launcher spelling: a truthy
    # non-bool such as "false" or 1 must not silently render the
    # PowerShell/.bat plan for a POSIX host (or vice versa).
    if type(windows) is not bool:
        raise ValueError(f'windows must be an exact bool: {windows!r}')
    ghidra = Path(_exact_path(ghidra, 'ghidra'))
    project_dir = _exact_path(project_dir, 'project_dir')
    binary = _exact_path(binary, 'binary')
    log = _exact_path(log, 'log')
    launcher = ghidra / 'support' / ('analyzeHeadless.bat' if windows else 'analyzeHeadless')
    if not launcher.is_file():
        raise ValueError(f'Selected Ghidra has no native headless launcher: {launcher}')
    command = [str(launcher), str(project_dir), name,
               '-import', str(binary), '-processor', 'x86:LE:64:default',
               '-analysisTimeoutPerFile', '1800', '-max-cpu', '4', '-log', str(log)]
    if windows:
        def quote(value):
            return "'" + str(value).replace("'", "''") + "'"
        return '\n'.join([
            '# PowerShell static import plan only; no node execution.',
            'New-Item -ItemType Directory -Force -Path ' + quote(project_dir) + ' | Out-Null',
            '& ' + ' '.join(quote(arg) for arg in command),
        ])
    return '\n'.join([
        '# Static import plan only. Creates a separate analysis project; no node execution.',
        'mkdir -p ' + shlex.quote(str(project_dir)),
        shlex.join(command),
    ])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--release', choices=['115'], required=True)
    args = p.parse_args()
    ghidra = locate_ghidra()
    if not ghidra:
        raise SystemExit('Set GHIDRA_INSTALL_DIR or GHIDRA_HOME to an installation with the native support/analyzeHeadless launcher')
    relative = f'artifacts/node/{args.release}/hl-node'
    item = manifest_item(ROOT, relative)
    missing = [field for field in ('size', 'sha256') if field not in item]
    if missing:
        raise SystemExit(f'provenance/artifacts.json entry for {relative} is missing {", ".join(missing)}')
    check(ROOT / relative, item)
    project_dir = ROOT / 'work/ghidra'
    name = f"hl-node-{args.release}-{item['sha256'][:12]}"
    if os.path.lexists(project_dir / (name + '.gpr')):
        raise SystemExit('Existing Ghidra project found. Reuse it explicitly; do not reimport or overwrite it.')
    print(render_import_plan(ghidra, project_dir, name, ROOT / relative,
                             ROOT / 'work' / f'{name}.ghidra.log', windows=os.name == 'nt'))


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError) as error:
        raise SystemExit(str(error)) from None
