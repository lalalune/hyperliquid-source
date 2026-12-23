"""Rerun the census of RE-002-node115-vendored-p20-rmp-containers, unchanged, for the extents it did not register.

Its selection treats every window outside this packet as taken, so the records written here are the FDEs that
the p20 rules accept and that no other packet holds. Only the packet paths are redirected to this directory.
Usage (from the repository root):
  python3 rescan.py                          verify census.json and bodies.bin
  python3 rescan.py --write BUILD [BUILD..]  select from builds of the p20 build.sh (all must agree)
  python3 rescan.py --register               also write the shard and pin the evidence
"""
import runpy
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / 'RE-002-node115-vendored-p20-rmp-containers'

census = runpy.run_path(str(SOURCE / 'census.py'), run_name='p20_census')['main'].__globals__
strict = census['require']
census.update(
    HERE=HERE,
    REL=HERE.relative_to(census['ROOT']).as_posix(),
    PREFIX='node115-p04-rmp-rescan-',
    SHARD='research/byte-windows/p04-rmp-rescan.json',
    require=lambda condition, message: strict(bool(condition), message),
)

if __name__ == '__main__':
    census['main'](sys.argv[1:])
