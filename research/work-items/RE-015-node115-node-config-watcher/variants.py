"""Rebuild every variants/*.rs as harness/app/src/node_config.rs and score it against node #115 0x2c7ee90.

Needs cargo +1.95.0 and the offline crate cache; restores the committed node_config.rs afterwards.
Usage: python3 variants.py [name ...]   (default: all variants, sorted by name)
"""
from __future__ import annotations

import difflib
import io
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

import verify as v

HERE = Path(__file__).resolve().parent
SRC = HERE / 'harness' / 'app' / 'src' / 'node_config.rs'


def score(code: bytes, node: bytes) -> str:
    a = [v.norm(x, True) for x in v.MD.disasm(code, 0)]
    b = [v.norm(x, True) for x in v.MD.disasm(node, 0)]
    m = sum(k.size for k in difflib.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks())
    mo, mn = v.masked(code), v.masked(node)
    return 'size %d/%d positional-masked-equal %d insns-matched(stack masked) %d/%d' % (len(code), len(node), sum(x == y for x, y in zip(mo, mn)), m, len(b))


def main() -> None:
    names = sys.argv[1:] or sorted(p.stem for p in sorted((HERE / 'variants').glob('*.rs')))
    node = v.Elf((v.ROOT / v.TARGET_REL).read_bytes()).fn(v.FN_VA)
    keep = SRC.read_text()
    tdir = Path(os.environ.get('RE015_NCW_TARGET_DIR', Path(tempfile.gettempdir()) / 're015-ncw-target'))
    env = dict(os.environ, CARGO_TARGET_DIR=str(tdir))
    try:
        for n in names:
            SRC.write_text((HERE / 'variants' / (n + '.rs')).read_text())
            r = subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-q', '-p', 'app'], cwd=HERE / 'harness', env=env, capture_output=True, text=True)
            if r.returncode:
                print(n, 'BUILD FAILED')
                continue
            data = (tdir / 'release' / 'app').read_bytes()
            sym = next(s for s in ELFFile(io.BytesIO(data)).get_section_by_name('.symtab').iter_symbols() if v.SYM in s.name)
            print(n, score(v.Elf(data).read(sym['st_value'], sym['st_size']), node))
    finally:
        SRC.write_text(keep)


if __name__ == '__main__':
    main()
