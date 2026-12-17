#!/usr/bin/env python3
"""Negative: build negatives/upstream-bincode-2.0.1 (published bincode 2.0.1 + derive, cargo ThinLTO, no -Z flag)
and diff the R9 encode instance against #115 0x2e374e0 (192 B) as normalised Intel disassembly.

Needs rustc 1.95.0 and the bincode 2.0.1 / tikv-jemallocator 0.6.0 crates in the local cargo cache (--offline).
The captured binary is disassembled, never executed. Prints the instruction counts and every differing line.
"""
import difflib, os, re, subprocess, sys, tempfile
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
TARGET = ROOT / 'artifacts/node/115/hl-node'
VA, SIZE = 0x2e374e0, 192


def norm(text):
    out = []
    for line in text.splitlines():
        m = re.match(r'\s+[0-9a-f]+:\s+(.*)', line)
        if not m or m.group(1).strip() == 'int3':
            continue
        x = re.sub(r'<[^>]*>', '', m.group(1))
        x = re.sub(r'#.*', '', x)
        x = re.sub(r'^(j[a-z]+|call)\s+[0-9a-f]+\s*$', r'\1 X', x)
        x = re.sub(r'\b[0-9a-f]{3,}\b', 'X', x)
        out.append(x.strip())
    return out


def objdump(*args):
    return subprocess.run(['objdump', '-d', '--no-show-raw-insn', '-Mintel', *args], capture_output=True, text=True,
                          check=True).stdout


def main():
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, RUSTFLAGS='-Csymbol-mangling-version=v0')
        subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--offline', '--locked', '--target-dir', tmp],
                       cwd=HERE / 'upstream-bincode-2.0.1', env=env, check=True, capture_output=True)
        dis = objdump(str(Path(tmp) / 'release/app'))
    heads = [b for b in dis.split('\n\n') if '>:' in b.strip().split('\n')[0]]
    body = next(b for b in heads if 'R9' in b.strip().split('\n')[0])
    ours = norm(body)
    target = norm(objdump(f'--start-address={VA}', f'--stop-address={VA + SIZE}', str(TARGET)))
    diff = [l for l in difflib.unified_diff(target, ours, lineterm='', n=0) if l[:1] in '+-' and l[:3] not in ('+++', '---')]
    print(f'target {len(target)} insns, upstream-bincode R9 {len(ours)} insns, {len(diff)} differing lines')
    for l in diff:
        print(l)
    return 0 if diff else 1


if __name__ == '__main__':
    sys.exit(main())
