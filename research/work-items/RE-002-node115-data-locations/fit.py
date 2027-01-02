#!/usr/bin/env python3
"""Score crates.io releases of one crate against the node #115 panic positions under z_vendor/<crate>.

    fit.py CRATE VERSION[,VERSION...]

A position agrees when the line exists and a token starts at the column (the rule of
../RE-002-node115-data-objects/versions.py). Releases missing from the cargo cache are fetched with
`cargo fetch` through a throwaway manifest; nothing is built or run.
"""
import glob
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[0] / 'RE-002-node115-data-objects'))
import scan  # noqa: E402
import versions  # noqa: E402


def source(crate, version):
    pattern = os.path.expanduser(f'~/.cargo/registry/src/*/{crate}-{version}/')
    if not glob.glob(pattern):
        d = Path(tempfile.mkdtemp())
        (d / 'Cargo.toml').write_text(f'[package]\nname = "probe"\nversion = "0.0.0"\nedition = "2021"\n'
                                      f'[dependencies]\n{crate} = "={version}"\n', encoding="utf-8")
        (d / 'src').mkdir()
        (d / 'src/lib.rs').write_text('', encoding="utf-8")
        subprocess.run(['cargo', 'fetch', '--manifest-path', str(d / 'Cargo.toml')], capture_output=True)
        subprocess.run(['cargo', 'metadata', '--format-version=1', '--manifest-path', str(d / 'Cargo.toml')],
                       capture_output=True)
    found = glob.glob(pattern)
    return found[0] if found else None


def main():
    crate, wanted = sys.argv[1], sys.argv[2].split(',')
    rows = sorted(versions.positions(scan.Node())[crate])
    for version in wanted:
        root = source(crate, version)
        print(crate, version, 'not available' if root is None else f'{versions.score(root, rows, {})}/{len(rows)}',
              flush=True)


if __name__ == '__main__':
    main()
