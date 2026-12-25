#!/usr/bin/env python3
"""Compare the rebuilt settle_two closure with node #115 0x2c62590..0x2c6281a.

Partial packet: the rebuild is not byte-identical. This script reports what the README states:
sizes, instruction counts, the number of instructions equal after normalising registers and
stack offsets (difflib alignment), and the callee classes of both bodies.

  python3 compare.py --build        build harness/ (cargo +1.95.0, offline) into a temp dir, then compare
  python3 compare.py --deps DIR     compare against an existing target/.../release/deps directory
"""
import argparse, collections, difflib, os, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
START, END = 0x2c62590, 0x2c6281a
SYM = "settle_two28_$u7b$$u7b$closure"


def objdump(args):
    return subprocess.run(['objdump', '-d', '--no-show-raw-insn', '-M', 'intel'] + args,
                          capture_output=True, text=True, check=True).stdout


def body(text):
    out = []
    for line in text.splitlines():
        m = re.match(r'^\s*[0-9a-f]+:\t(.*)$', line)
        if m:
            out.append(m.group(1))
    return out


def norm(ins):
    ins = re.sub(r'\s+#.*$', '', ins).strip()
    ins = re.sub(r'<.*?>', '', ins).strip()
    ins = re.sub(r'^(j[a-z]+|call)\s+[0-9a-f]+$', r'\1 X', ins)
    ins = re.sub(r'rip\+0x[0-9a-f]+', 'rip+R', ins)
    ins = re.sub(r'\[rsp\+0x[0-9a-f]+\]', '[rsp+S]', ins)
    ins = re.sub(r'\b(r[a-z0-9]+|e[a-z]{2}|[a-d][lh]|[sd]il|[sb]pl|r\d+[dwb]?|xmm\d+)\b', 'R', ins)
    return re.sub(r'\s+', ' ', ins)


def callee_class(ins, relocs):
    if not ins.startswith('call'):
        return None
    return relocs.pop(0) if relocs else ins


def compiled(deps):
    for obj in sorted(Path(deps).glob('*hl_bole_l1*.rcgu.o.rcgu.o')):
        syms = subprocess.run(['nm', '-S', str(obj)], capture_output=True, text=True).stdout
        for line in syms.splitlines():
            parts = line.split()
            if len(parts) == 4 and parts[2] in 'tT' and SYM in parts[3]:
                text = objdump(['-r', '--disassemble=' + parts[3], str(obj)])
                return obj, int(parts[1], 16), text
    sys.exit('settle_two closure not found under ' + str(deps))


def build(extra=''):
    tmp = tempfile.mkdtemp(prefix="bole-settle-leg-")
    flags = '-C save-temps ' + extra
    env = dict(os.environ, CARGO_TARGET_DIR=tmp, CARGO_INCREMENTAL='0', RUSTFLAGS=flags.strip())
    res = subprocess.run(['cargo', '+1.95.0', 'build', '--release', '--target', 'x86_64-unknown-linux-gnu', '--offline'],
                         cwd=HERE / 'harness', env=env, check=True, capture_output=True, text=True)
    return Path(tmp) / 'x86_64-unknown-linux-gnu/release/deps', res.stderr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--deps')
    ap.add_argument('--build', action='store_true')
    ap.add_argument('--extra-rustflags', default='',
                    help='diagnostic only: extra RUSTFLAGS for --build, not part of the recipe')
    ap.add_argument('--inline-remarks', action='store_true',
                    help='with --build: print LLVM inliner remarks for calls not inlined into State::quote')
    a = ap.parse_args()
    if a.build:
        extra = a.extra_rustflags
        if a.inline_remarks:
            extra += ' -C llvm-args=-pass-remarks-missed=inline'
        deps, log = build(extra)
        if a.inline_remarks:
            for line in sorted(set(log.splitlines())):
                if 'not inlined into' in line and SYM in line.split('not inlined into')[1]:
                    print('remark', line.split(': ', 1)[-1][:400])
    else:
        deps = Path(a.deps)
    obj, size, text = compiled(deps)
    relocs = [l.split()[-1] for l in text.splitlines() if 'R_X86_64_PLT32' in l or 'R_X86_64_GOTPCREL' in l]
    mine = body(text)
    node = body(objdump(['--start-address=%d' % START, '--stop-address=%d' % END, str(NODE)]))
    print('node115 0x%x..0x%x: %d bytes, %d instructions' % (START, END, END - START, len(node)))
    print('rebuilt settle_two closure: %d bytes, %d instructions' % (size, len(mine)))
    frame = lambda b: next((i.split(',')[1] for i in b if i.startswith('sub') and 'rsp,' in i), '?')
    print('frame (sub rsp): node %s, rebuilt %s' % (frame(node), frame(mine)))
    t = [norm(i) for i in node]
    m = [norm(i) for i in mine]
    sm = difflib.SequenceMatcher(None, t, m, autojunk=False)
    eq = sum(b.size for b in sm.get_matching_blocks())
    print('normalised instructions aligned equal: %d of %d (node) / %d (rebuilt)' % (eq, len(t), len(m)))
    ct, cm = collections.Counter(t), collections.Counter(m)
    print('normalised instruction multiset overlap (order-independent): %d of %d' % (sum(min(ct[x], cm[x]) for x in ct), len(t)))
    print('raw byte identity: %s' % ('yes' if size == END - START and eq == len(t) == len(m) else 'no'))
    tc = collections.Counter(i.split('# ')[-1].split()[0] if 'rip' in i else i.split()[-1]
                             for i in node if i.startswith('call'))
    mc = collections.Counter(r.split('-0x')[0] for r in relocs)
    print('node direct/GOT call targets: %d calls, %d distinct' % (sum(tc.values()), len(tc)))
    print('rebuilt call relocations: %d calls, %d distinct' % (sum(mc.values()), len(mc)))
    for k, v in sorted(mc.items()):
        print('  rebuilt %3d %s' % (v, k[:110]))


if __name__ == '__main__':
    main()
