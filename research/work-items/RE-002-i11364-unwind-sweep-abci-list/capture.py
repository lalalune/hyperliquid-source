#!/usr/bin/env python3
"""Run the builds of recipes.tsv for x86-64 Linux and keep their relocatable objects. Nothing is fetched and nothing of the node is run.

Every recipe is a committed packet's own build, with its own sources and options. host/ goes in front of PATH: it lets the scripts, which
were written on Linux, run on another host too. In a command $p is the packet and $W the start of a new path in work/.

  capture.py [PACKET...]     objects in work/abci-list-objects/<packet>/

`tree P [Q...]` in a command makes work/unwind-tree with copies of these packets and links to all others, for a build that needs a change:
  - RE-009-i3910-storage-exchange-abci-hash-wave3: abci_hash_base_crate.rs of this packet in place of base_crate.rs
  - RE-009-i3923-l1-linked-digest-115, RE-001-node115-abci-meta-rmp: the lock file is made again, without a network
`here` in a command sets a directory source with the crates that crates.tsv names.
"""
import glob
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in HERE.parents if (p / 'AGENTS.md').is_file())
KEPT, CRATES = ROOT / 'work/abci-list-objects', ROOT / 'work/unwind-crates'
HEAD = f'''tree() {{ rm -rf work/unwind-tree; mkdir work/unwind-tree; for x in research/work-items/*; do ln -s "../../$x" work/unwind-tree/; done
  for x in "$@"; do rm "work/unwind-tree/$x"; cp -R "research/work-items/$x" work/unwind-tree/; done; }}
here() {{ export UNWIND_CRATES={CRATES}; }}
'''


def recipes(wanted):
    for line in (HERE / 'recipes.tsv').read_text().splitlines()[1:]:
        packet, command = line.split('\t')
        if not wanted or packet in wanted:
            yield packet, command


def crates():
    """Directory source of crates.tsv: the exact version from the registry cache or a vendored copy, or a near version under the asked number."""
    shutil.rmtree(CRATES, ignore_errors=True)
    CRATES.mkdir(parents=True)
    registry = Path(os.environ.get('CARGO_HOME', Path.home() / '.cargo')) / 'registry/src'
    rows = [line.split('\t') for line in (HERE / 'crates.tsv').read_text().splitlines()[1:]]
    for name, version, checksum, used in rows:
        folder = f'{name}-{used}'
        found = sorted([*registry.glob(f'*/{folder}'), *ROOT.glob(f'src/*/vendor/{folder}'), *ROOT.glob(f'src/*/*/vendor/{folder}')])
        if not found:
            print('missing', folder)
            continue
        out = CRATES / f'{name}-{version}'
        out.mkdir()
        for path in found[0].iterdir():
            if path.name not in ('.cargo-checksum.json', '.cargo-ok') and (used == version or path.name != 'Cargo.toml'):
                (out / path.name).symlink_to(path)
        if used != version:
            text = (found[0] / 'Cargo.toml').read_text()
            (out / 'Cargo.toml').write_text(re.sub(r'(?m)^version = "[^"]*"', f'version = "{version}"', text, count=1))
        (out / '.cargo-checksum.json').write_text(json.dumps({'files': {}, 'package': checksum}, sort_keys=True))


def main(wanted):
    tools = {'UNWIND_RUSTC': shutil.which('rustc'), 'UNWIND_CARGO': shutil.which('cargo')}
    host, gnu = HERE / 'host', shutil.which('grealpath')        # the scripts use GNU options of cp, mktemp and realpath
    folder = f'{Path(gnu).resolve().parents[1]}/libexec/gnubin:' if gnu else ''
    env = dict(os.environ, **tools, PATH=f'{host}:{folder}{os.environ["PATH"]}', RUSTC_WRAPPER=str(host / 'rustc'), CARGO_NET_OFFLINE='true', CARGO_INCREMENTAL='0',
               CARGO_BUILD_JOBS='4', JOBS='4', PYTHONDONTWRITEBYTECODE='1', CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=str(host / 'ld'),
               CC_x86_64_unknown_linux_gnu=str(host / 'linux-cc'), AR_x86_64_unknown_linux_gnu=shutil.which('ar'))
    for packet, command in recipes(wanted):
        if 'here;' in command:
            crates()
        kept, start, short = KEPT / packet, time.time(), 'work/unw-' + packet[-24:]
        shutil.rmtree(kept, ignore_errors=True)
        kept.mkdir(parents=True)
        run = subprocess.run(['bash', '-c', HEAD + command], cwd=ROOT, capture_output=True, text=True,
                             env=dict(env, UNWIND_KEEP=str(kept), HERE=str(HERE), p=f'research/work-items/{packet}', W=short))
        n = len(list(kept.iterdir()))
        print(packet, 'status', run.returncode, f'{time.time() - start:.0f}s', n, 'objects', '' if n else repr((run.stderr or run.stdout)[-900:]), flush=True)
        for path in glob.glob(str(ROOT / short) + '*'):
            shutil.rmtree(path, ignore_errors=True)
        for path in ([CRATES] if 'here;' in command else []) + ([ROOT / 'work/unwind-tree'] if 'tree ' in command else []):
            shutil.rmtree(path, ignore_errors=True)


if __name__ == '__main__':
    main(sys.argv[1:])
