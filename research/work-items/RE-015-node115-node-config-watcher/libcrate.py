"""Lib-crate harness (harness/ncl + harness/libapp): score 0x2c7ee90 and its sibling 0x2c7f100 against node #115.

Also prints the node-side facts for the sibling's format arguments (template 0x43ec01, promoted &str statics).
Needs cargo +1.95.0 and the offline crate cache for the build part; --node-only skips the build.
Usage: python3 libcrate.py [--node-only]
"""
from __future__ import annotations

import difflib
import io
import os
import subprocess
import struct
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

import verify as v

HERE = Path(__file__).resolve().parent
FNS = [('17NodeConfigWatcher3new17h', 0x2C7EE90), ('15FirewallWatcher3new17h', 0x2C7F100)]
SIB_TEMPLATE = 0x43EC01
SIB_ARGS = [0x453AA0, 0x63FC0F8]


def node_facts(e: v.Elf) -> None:
    t = e.read(SIB_TEMPLATE, 33)
    print("sibling template 0x43ec01 bytes", t.hex())
    print('sibling template literal pieces', [t[3:26].decode(), t[28:33].decode()])
    for a in SIB_ARGS:
        ptr, ln = struct.unpack('<QQ', e.read(a, 16))
        tgt = e.relative.get(a)
        text = e.read(tgt, ln).decode() if tgt is not None and ln else ''
        print('sibling fmt arg &str at %s: ptr word %s len %d relative %s text %r' % (hex(a), hex(ptr), ln, hex(tgt) if tgt is not None else None, text))


def score(code: bytes, node: bytes) -> None:
    a = [v.norm(x, False) for x in v.MD.disasm(code, 0)]
    b = [v.norm(x, False) for x in v.MD.disasm(node, 0)]
    sa = [v.norm(x, True) for x in v.MD.disasm(code, 0)]
    sb = [v.norm(x, True) for x in v.MD.disasm(node, 0)]
    m = sum(k.size for k in difflib.SequenceMatcher(None, a, b, autojunk=False).get_matching_blocks())
    ms = sum(k.size for k in difflib.SequenceMatcher(None, sa, sb, autojunk=False).get_matching_blocks())
    mo, mn = v.masked(code), v.masked(node)
    print('  size %d/%d positional-masked-equal %d insns-matched %d/%d (stack masked %d/%d)' % (len(code), len(node), sum(x == y for x, y in zip(mo, mn)), m, len(b), ms, len(sb)))
    for line in difflib.unified_diff(a, b, 'ours', 'node', lineterm='', n=0):
        print('   ', line)


def build(cgu: str) -> bytes:
    tdir = Path(os.environ.get('RE015_NCW_TARGET_DIR', Path(tempfile.gettempdir()) / 're015-ncw-target')) / ('lib-cgu' + cgu)
    env = dict(os.environ, CARGO_TARGET_DIR=str(tdir), CARGO_PROFILE_RELEASE_CODEGEN_UNITS=cgu)
    subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '-q', '-p', 'libapp'], cwd=HERE / 'harness', env=env, check=True, capture_output=True)
    return (tdir / 'release' / 'libapp').read_bytes()


def main() -> None:
    e = v.Elf((v.ROOT / v.TARGET_REL).read_bytes())
    node_facts(e)
    if '--node-only' in sys.argv:
        return
    for cgu in ('1', '16'):
        data = build(cgu)
        syms = list(ELFFile(io.BytesIO(data)).get_section_by_name('.symtab').iter_symbols())
        for name, va in FNS:
            s = next(x for x in syms if name in x.name)
            print('codegen-units=%s %s vs node %s' % (cgu, name, hex(va)))
            score(v.Elf(data).read(s['st_value'], s['st_size']), e.fn(va))


if __name__ == '__main__':
    main()
