#!/usr/bin/env python3
"""Print a verified, release-specific Ghidra import command; do not launch it."""
import argparse
import json
import os
import re
from pathlib import Path, PosixPath, WindowsPath
import shlex

from artifacts import ROOT, check, manifest_item
from doctor import locate_ghidra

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
    # The four paths are exact Path values: an int/str spelling
    # was str()-coerced into the rendered plan (naming a project
    # directory/binary/log nobody passed), a str ghidra crashed
    # raw on the / join, and a Path subclass spells its text
    # through __str__/__truediv__.
    for label, path in (('ghidra', ghidra), ('project_dir', project_dir),
                        ('binary', binary), ('log', log)):
        if type(path) not in (PosixPath, WindowsPath):
            raise ValueError(f'{label} must be an exact Path: {path!r}')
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
