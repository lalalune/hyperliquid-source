"""RE-008: BTree encoder 18-byte extent gap vs node #115 (static, no execution of captured binaries).

Builds the pinned consensus encoder ABI harness (consensus_encode.rs + signing writers.rs) with
rustc 1.95.0, then (a) compares the BTreeMap/BTreeSet VecWriter encoders against node #115 FDE extents
0x51ff790 (781 B) and 0x542d2c0 (721 B) and (b) recompiles the same optimized IR with llc-22 after attaching
one branch_weights !{1,7} to the runtime-unroll prolog guard (the lcmp.mod.not branch) of the B-tree
leftmost-descent loop. Instruction streams are compared after normalizing branch/call targets,
RIP displacements and NOP padding. Usage: python3 -B layout.py [workdir]
"""
import difflib, hashlib, os, re, subprocess, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SRC = [ROOT / 'research/work-items/RE-008-node115-consensus-bincode-encode-byte-matches/consensus_encode.rs',
       ROOT / 'research/work-items/RE-008-node115-consensus-signing/writers.rs']
FLAGS = ['--target=x86_64-unknown-linux-gnu', '--edition=2021', '--crate-type=rlib', '--crate-name', 'cs_bincode_enc',
         '-C', 'opt-level=3', '-C', 'overflow-checks=yes', '-C', 'relocation-model=pie', '-C', 'lto=off']
CASES = [('map', r'BTreeMap.*u64.*Encode', 0x51ff790, 781), ('set', r'BTreeSet.*Encode', 0x542d2c0, 721)]

def run(*a, **k):
    return subprocess.run(a, check=True, capture_output=True, text=True, **k).stdout

def norm(lines):
    out = []
    for l in lines:
        m = re.match(r'\s+[0-9a-f]+:\t(.*)', l)
        if not m:
            continue
        s = re.sub(r'^(j[a-z]+|call)\s+\S+.*', r'\1 X', m.group(1))
        s = re.sub(r'<[^>]*>|#.*', '', s)
        s = re.sub(r'rip\+0x[0-9a-f]+', 'rip+R', s)
        s = re.sub(r'.*\bnop\b.*', 'nop', s)
        out.append(s.strip())
    return [x for x in out if x != 'nop']

def target(va, n):
    return norm(run('objdump', '-d', '--no-show-raw-insn', '-Mintel', f'--start-address={va}', f'--stop-address={va+n}', str(BIN)).splitlines())

def compiled(obj, pat):
    for l in run('nm', '-S', '--defined-only', obj).splitlines():
        p = l.split()
        if len(p) == 4 and re.search(pat, p[3]):
            return p[3], int(p[1], 16), norm(run('objdump', '-d', '--no-show-raw-insn', '-Mintel', '--section=.text.' + p[3], obj).splitlines())
    raise SystemExit(f'missing {pat}')

def report(tag, obj, w):
    for name, pat, va, n in CASES:
        sym, size, a = compiled(obj, pat)
        b = target(va, n)
        sm = difflib.SequenceMatcher(None, a, b, autojunk=False)
        print(f'{tag} {name} 0x{va:x}: compiled {size} B / target {n} B; insns {len(a)}/{len(b)}; ratio {sm.ratio():.4f}', file=w)
        for op, i1, i2, j1, j2 in sm.get_opcodes():
            if op != 'equal':
                print(f'  {op} src[{i1}:{i2}] {a[i1:i2]} | tgt[{j1}:{j2}] {b[j1:j2]}', file=w)

def main():
    work = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / 'work/re008-btree-layout').resolve()
    work.mkdir(parents=True, exist_ok=True)
    assert hashlib.sha256(BIN.read_bytes()).hexdigest() == SHA
    (work / 'c.rs').write_text(SRC[0].read_text() + '\n' + SRC[1].read_text())
    os.chdir(work)
    run('rustc', '+1.95.0', *FLAGS, '--emit=obj,llvm-ir', '-o', 'c.o', 'c.rs')
    w = sys.stdout
    print('rustc:', run('rustc', '+1.95.0', '--version').strip(), '| llc:', ' '.join(run('llc-22', '--version').split()[:4]), file=w)
    report('rustc-obj', 'c.o', w)
    ll = Path('c.ll').read_text().split('\n')
    md, k = [], 0
    for name, pat, va, n in CASES:
        s = next(i for i, l in enumerate(ll) if l.startswith('define') and re.search(pat, l))
        i = next(i for i in range(s, len(ll)) if re.match(r'\s*br i1 %lcmp\.mod\d*\.not,', ll[i]))
        ll[i] += f', !prof !{9900+k}'
        md.append(f'!{9900+k} = !{{!"branch_weights", i32 1, i32 7}}')
        k += 1
    Path('w.ll').write_text('\n'.join(ll) + '\n' + '\n'.join(md) + '\n')
    for tag, src in (('llc-plain', 'c.ll'), ('llc-guard-1:7', 'w.ll')):
        run('llc-22', '-O3', '-relocation-model=pic', '-function-sections', '-trap-unreachable', '-filetype=obj', src, '-o', tag + '.o')
        report(tag, tag + '.o', w)

if __name__ == '__main__':
    main()
