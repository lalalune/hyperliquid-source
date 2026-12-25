#!/usr/bin/env python3
"""Negative controls for RE-017 voted_stake_helper (0x4351520).

Rebuilds the voted-stake helper under other codegen-unit counts and source shapes and
reports its size and the number of differing normalized instructions against node #115
(operands of calls, jumps and rip-relative references are ignored).

  controls.py   run every control and print one line each
"""
import difflib
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from elf_index import sections  # noqa: E402

START, END = 0x4351520, 0x43516c2
CONTROLS = [
    ('this harness, codegen-units=1 (registered build)', 'research/work-items/RE-017-node115-voted-stake-sum/harness/Cargo.toml', '1', 'staking_voted_stake_probe'),
    ('this harness, codegen-units=16', 'research/work-items/RE-017-node115-voted-stake-sum/harness/Cargo.toml', '16', 'staking_voted_stake_probe'),
    ('RE-011 batch-24 probe (lookup inline in the while loop), codegen-units=1', 'research/work-items/RE-011-node115-bridge-identity-batch-24/Cargo.toml', '1', 'bridge_prune_quorum_probe'),
    ('RE-011 batch-24 probe (lookup inline in the while loop), codegen-units=16', 'research/work-items/RE-011-node115-bridge-identity-batch-24/Cargo.toml', '16', 'bridge_prune_quorum_probe'),
]

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def norm(code):
    out = []
    for i in md.disasm(code, 0):
        if i.mnemonic == 'nop' or i.mnemonic.startswith('nop'):
            continue
        if i.mnemonic in ('xchg',) and i.op_str == 'ax, ax':
            continue
        keep = not ('rip' in i.op_str or i.mnemonic[0] == 'j' or i.mnemonic == 'call')
        out.append(i.mnemonic + ' ' + (i.op_str if keep else ''))
    return out


def target():
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    text = next(s for s in sections(data) if s['name'] == '.text')
    off = text['offset'] + START - text['address']
    return data[off:off + END - START]


def helper(obj_dir, crate):
    for obj in sorted(obj_dir.glob(crate + '.' + crate + '*.rcgu.o')):
        nm = subprocess.run(['nm', '-S', str(obj)], capture_output=True, text=True).stdout
        for line in nm.splitlines():
            f = line.split()
            if len(f) == 4 and '18voted_stake_helper17h' in f[3]:
                raw = obj.read_bytes()
                for s in sections(raw):
                    if s['name'] == '.text.' + f[3]:
                        return raw[s['offset']:s['offset'] + int(f[1], 16)]
    raise SystemExit('voted_stake_helper not found in ' + str(obj_dir))


def main():
    tgt = norm(target())
    for label, manifest, cgu, crate in CONTROLS:
        with tempfile.TemporaryDirectory(prefix='re017-vsum-ctl-') as td:
            env = dict(os.environ, CARGO_TARGET_DIR=td, CARGO_BUILD_JOBS='4', CARGO_INCREMENTAL='0',
                       CARGO_PROFILE_RELEASE_CODEGEN_UNITS=cgu)
            subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--lib', '--offline', '--locked',
                            '--manifest-path', str(ROOT / manifest), '--', '-C', 'save-temps',
                            '-C', 'link-arg=-Wl,--unresolved-symbols=ignore-all'],
                           check=True, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            body = helper(Path(td) / 'release/deps', crate)
        mine = norm(body)
        diff = sum(max(i2 - i1, j2 - j1) for tag, i1, i2, j1, j2 in
                   difflib.SequenceMatcher(None, mine, tgt, False).get_opcodes() if tag != 'equal')
        print(f'{label}: {len(body)} B (target {END - START} B), {len(mine)} vs {len(tgt)} instructions, '
              f'{diff} differing normalized instructions')


if __name__ == '__main__':
    main()
