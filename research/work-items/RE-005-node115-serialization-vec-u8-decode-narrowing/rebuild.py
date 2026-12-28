#!/usr/bin/env python3
"""RE-005: narrow node #115 0x232bd60 (bincode_fork decode_vec_with::<u8>) with a ThinLTO + jemalloc rebuild.

Target: artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

  rebuild.py --rebuild   cargo-build harness/ twice (codegen-units 16 and the control 1), compare the
                         normalized instruction streams with the target FDE and require records.json
  rebuild.py --write     the same, then write records.json

Normalization drops branch/call targets and RIP-relative displacements only; register names, stack
offsets, instruction order and block layout are compared as-is. This is a narrowing, not a match:
no byte window is credited. Needs cargo +1.95.0 and the tikv-jemallocator 0.6.0 crate in the local
cargo cache (offline build). The captured binary is parsed, never executed.
"""
from __future__ import annotations

import argparse
import difflib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import fde_extents  # noqa: E402

TARGET = 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA = 0x232bd60
VA2 = 0x5824b60  # second copy (CGU 2, next to the u64::decode copy 0x5821250)
SYMBOL = '6vecmod15decode_vec_with'


def norm(text):
    out = []
    for line in text.splitlines():
        parts = line.split('\t')
        if len(parts) < 2 or 'int3' in line or not re.match(r'^\s*[0-9a-f]+:', line):
            continue
        ins = re.sub(r'<.*', '', parts[-1]).strip()
        ins = re.sub(r'^(j[a-z]+|call) +[0-9a-f]+$', r'\1 X', ins)
        ins = re.sub(r'\[rip\+0x[0-9a-f]+\].*', '[rip+G]', ins)
        out.append(ins)
    return out


def objdump(*args):
    return subprocess.run(['objdump', '-d', '--no-show-raw-insn', '-M', 'intel', *map(str, args)],
                          capture_output=True, text=True, check=True).stdout


def target_stream(va=VA):
    import hashlib
    data = (ROOT / TARGET).read_bytes()
    assert hashlib.sha256(data).hexdigest() == SHA256, 'target SHA-256'
    _, rows, _ = fde_extents(data)
    end = next(r['end'] for r in rows if r['start'] == va)
    return end - va, norm(objdump(f'--start-address={va:#x}', f'--stop-address={end:#x}', ROOT / TARGET))


def build(cgus):
    with tempfile.TemporaryDirectory(prefix='hl-vecu8-') as tmp:
        ws = Path(tmp) / 'ws'
        shutil.copytree(HERE / 'harness', ws)
        env = dict(os.environ, RUSTFLAGS='-Csave-temps', CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(cgus))
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--target-dir', str(Path(tmp) / 't')],
                       cwd=ws, env=env, check=True, capture_output=True)
        hits = []
        for obj in sorted((Path(tmp) / 't/release/deps').glob('app-*.o')):
            for line in subprocess.run(['nm', '-S', obj], capture_output=True, text=True).stdout.splitlines():
                f = line.split()
                if len(f) == 4 and f[2] in 'Tt' and SYMBOL in f[3]:
                    hits.append((obj, f[3], int(f[1], 16)))
        assert len(hits) == 1, hits
        obj, sym, size = hits[0]
        cgu = re.search(r'cgu\.(\d+)', obj.name)
        return dict(codegen_units=cgus, object_cgu=int(cgu[1]) if cgu else None, symbol=sym, bytes=size,
                    stream=norm(objdump(f'--disassemble={sym}', obj)))


def compare(tgt, built):
    diff = [l for l in difflib.unified_diff(tgt, built['stream'], 'target', 'rebuilt', n=0, lineterm='')
            if not l.startswith(('---', '+++'))]
    hunks = [l for l in diff if l.startswith('@@')]
    changed = [l for l in diff if l[:1] in '+-']
    return dict(codegen_units=built['codegen_units'], symbol=built['symbol'], rebuilt_bytes=built['bytes'],
                rebuilt_instructions=len(built['stream']), hunks=len(hunks), changed_lines=len(changed), diff=diff)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument('--rebuild', action='store_true')
    g.add_argument('--write', action='store_true')
    a = ap.parse_args()
    tbytes, tgt = target_stream()
    t2bytes, tgt2 = target_stream(VA2)
    builds = {n: build(n) for n in (16, 1)}
    rep = dict(target=dict(path=TARGET, sha256=SHA256, va=hex(VA), bytes=tbytes, instructions=len(tgt)),
               rustc='1.95.0 (59807616e 2026-04-14)', profile='release, opt-level 3, lto thin, overflow-checks',
               runs=[compare(tgt, builds[n]) for n in (16, 1)],
               second_copy=dict(va=hex(VA2), bytes=t2bytes, instructions=len(tgt2),
                                runs=[compare(tgt2, builds[n]) for n in (16, 1)]))
    for r in rep['runs']:
        print(f"codegen-units={r['codegen_units']}: rebuilt {r['rebuilt_bytes']} B / {r['rebuilt_instructions']} insns "
              f"vs target {tbytes} B / {len(tgt)} insns; {r['hunks']} diff hunks, {r['changed_lines']} changed lines")
        for l in r['diff']:
            print('   ', l)
    for r in rep['second_copy']['runs']:
        print(f"second copy {VA2:#x} ({t2bytes} B / {len(tgt2)} insns) vs codegen-units={r['codegen_units']} rebuild "
              f"({r['rebuilt_bytes']} B): {r['hunks']} diff hunks, {r['changed_lines']} changed lines")
        for l in r['diff'] if r['codegen_units'] == 1 else []:
            print('   ', l)
    path = HERE / 'records.json'
    if a.write:
        path.write_text(json.dumps(rep, indent=1) + '\n', encoding="utf-8")
        print('WROTE records.json')
    else:
        assert json.loads(path.read_text(encoding="utf-8")) == rep, 'rebuild differs from records.json'
        print('REBUILD OK: matches records.json')


if __name__ == '__main__':
    main()
