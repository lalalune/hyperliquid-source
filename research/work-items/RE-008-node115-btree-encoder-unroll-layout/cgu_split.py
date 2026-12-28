"""RE-008: ThinLTO codegen-unit partition replay for the BTree encoders (static; no captured binary is run).

Emits the same rustc 1.95.0 unoptimized bitcode as pipeline.py, then emulates rustc's CGU partitioning with
llvm-extract-22: module A holds the encoder monomorphs plus a chosen set of BTree helper monomorphs, module B
holds everything else. Each module runs thinlto-pre-link<O3> on its own (so A cannot inline Iter::next,
init_front, ... before the link step), the two are linked, thinlto<O3> runs on the result and llc-22 emits
code with rustc's trap settings. Each partition reports map/set size, the normalized ratio against node #115
and, for the selected partitions, a raw byte comparison in which only the bytes covered by ELF relocations
of the compiled object are masked. Usage: python3 -B cgu_split.py [workdir]
"""
import difflib, os, re, subprocess, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import layout as L

HELPERS = {
    'next_kv': r'navigate227_.*Leaf\$GT\$\$C\$.*Edge\$GT\$\$GT\$7next_kv',
    'into_kv': r'node173Handle.*Immut.*KV\$GT\$7into_kv',
    'next_leaf_edge': r'navigate235_.*LeafOrInternal.*KV\$GT\$\$GT\$14next_leaf_edge',
    'iter_next': r'btree\.\.map\.\.Iter.*Iterator\$GT\$4next',
    'init_front': r'LazyLeafRange.*10init_front',
}
ENC = [r'BTreeMap\$LT\$\$u5b\$u8.*u64.*Encode\$GT\$6encode', r'BTreeSet\$LT\$\$u5b\$u8.*Encode\$GT\$6encode']
PARTITIONS = [
    ('single module (no split)', None),
    ('A = encoders only', []),
    ('A = encoders + next_kv', ['next_kv']),
    ('A = encoders + next_kv + into_kv', ['next_kv', 'into_kv']),
    ('A = encoders + next_kv + next_leaf_edge', ['next_kv', 'next_leaf_edge']),
    ('A = encoders + next_kv + into_kv + iter_next', ['next_kv', 'into_kv', 'iter_next']),
    ('A = encoders + next_kv + into_kv + init_front', ['next_kv', 'into_kv', 'init_front']),
]
RAW = {'A = encoders + next_kv + into_kv', 'A = encoders + next_kv + next_leaf_edge'}

def sh(*a):
    return subprocess.run(a, check=True, capture_output=True, text=True).stdout

def defined(ll):
    return [m.group(1) for m in re.finditer(r'^define [^@]*@"?([^"(]+)', ll, re.M)]

def target_bytes(va, n):
    data = L.BIN.read_bytes()
    for l in sh('readelf', '-lW', str(L.BIN)).splitlines():
        p = l.split()
        if p and p[0] == 'LOAD':
            off, v, fs = int(p[1], 16), int(p[2], 16), int(p[4], 16)
            if v <= va and va + n <= v + fs:
                return data[off + va - v: off + va - v + n]
    raise SystemExit(f'{va:#x} not file-backed')

def raw(o, name, pat, va, n):
    sym = next(l.split()[2] for l in sh('nm', '--defined-only', o).splitlines() if re.search(pat, l))
    sec = '.text.' + sym
    sh('objcopy', '-O', 'binary', '--only-section=' + sec, o, 'sec.bin')
    a = Path('sec.bin').read_bytes()
    mask, rels = set(), []
    for l in sh('objdump', '-r', '--section=' + sec, o).splitlines():
        p = l.split()
        if len(p) >= 3 and re.fullmatch(r'[0-9a-f]{16}', p[0]):
            off = int(p[0], 16); mask.update(range(off, off + 4)); rels.append((off, p[1], p[2]))
    b = target_bytes(va, n)
    diff = [i for i in range(max(len(a), len(b))) if i not in mask and (i >= len(a) or i >= len(b) or a[i] != b[i])]
    out = [f'  raw {name}: {len(a)} B vs {n} B; relocation-masked bytes {len(mask)}; other differing bytes {len(diff)}']
    for off, kind, tgt in rels:
        v = int.from_bytes(b[off:off + 4], 'little', signed=True)
        out.append(f'    +{off:#05x} {kind} {tgt[:70]} -> node #115 field {v:#x} (next insn {va + off + 4 + v:#x})')
    return out

def main():
    work = Path(sys.argv[1] if len(sys.argv) > 1 else L.ROOT / 'work/re008-cgu-split').resolve()
    work.mkdir(parents=True, exist_ok=True)
    os.chdir(work)
    Path('c.rs').write_text(L.SRC[0].read_text(encoding="utf-8") + '\n' + L.SRC[1].read_text(encoding="utf-8"), encoding="utf-8")
    fl = [f for f in L.FLAGS if f != 'lto=off'][:-1]
    sh('rustc', '+1.95.0', *fl, '-C', 'codegen-units=1', '-C', 'no-prepopulate-passes', '--emit=llvm-bc', '-o', 'u.bc', 'c.rs')
    names = defined(sh('llvm-dis-22', 'u.bc', '-o', '-'))
    print('opt:', ' '.join(sh('opt-22', '--version').split()[:4]))
    print('llc: -O3 -relocation-model=pic -function-sections -trap-unreachable -no-trap-after-noreturn')
    for tag, helpers in PARTITIONS:
        if helpers is None:
            sh('opt-22', '-passes=thinlto-pre-link<O3>', 'u.bc', '-o', 'm.bc')
        else:
            pats = ENC + [HELPERS[h] for h in helpers]
            sel = [n for n in names if any(re.search(p, n) for p in pats)]
            fx = ['--func=' + n for n in sel]
            sh('llvm-extract-22', *fx, 'u.bc', '-o', 'a.bc')
            sh('llvm-extract-22', '--delete', *fx, 'u.bc', '-o', 'b.bc')
            sh('opt-22', '-passes=thinlto-pre-link<O3>', 'a.bc', '-o', 'a1.bc')
            sh('opt-22', '-passes=thinlto-pre-link<O3>', 'b.bc', '-o', 'b1.bc')
            sh('llvm-link-22', 'a1.bc', 'b1.bc', '-o', 'm.bc')
            tag += f' ({len(sel)} functions in A)'
        sh('opt-22', '-passes=thinlto<O3>', 'm.bc', '-o', 'm1.bc')
        sh('llc-22', '-O3', '-relocation-model=pic', '-function-sections', '-trap-unreachable', '-no-trap-after-noreturn',
           '-filetype=obj', 'm1.bc', '-o', 'm.o')
        cols, extra = [], []
        for name, pat, va, n in L.CASES:
            sym, size, a = L.compiled('m.o', pat)
            r = difflib.SequenceMatcher(None, a, L.target(va, n), autojunk=False).ratio()
            cols.append(f'{name} {size}/{n} B ratio {r:.4f}')
            if tag.split(' (')[0] in RAW:
                extra += raw('m.o', name, pat, va, n)
        print(f'{tag}: ' + '; '.join(cols))
        for e in extra:
            print(e)
    bindings()

BINDINGS = L.ROOT / "research/work-items/RE-008-node115-consensus-signing-bindings/write.rs"
BFLAGS = ["--target=x86_64-unknown-linux-gnu", "--edition=2021", "--crate-name", "cs_bincode_enc", "-Copt-level=3",
          "-Coverflow-checks=yes", "-Ccodegen-units=1", "-Cllvm-args=-inline-cold-callsite-threshold=90",
          "--crate-type=rlib", "-Crelocation-model=pie"]
BENC = r"Encode\$GT\$6encode17h(094e|ec80|b94a|e41e)"
BCASES = [("write_tree", r"BTreeMap.*u64.*Encode.*17h(b94a|e41e)", 0x51ff790, 781),
          ("tree_size", r"BTreeMap.*u64.*Encode.*17h(b94a|e41e)", 0x5200190, 761),
          ("write_set", r"BTreeSet.*Encode.*17h(094e|ec80)", 0x542d2c0, 721),
          ("set_size", r"BTreeSet.*Encode.*17h(094e|ec80)", 0x542d860, 676)]

def bindings():
    sh("rustc", "+1.95.0", *BFLAGS, "-Cno-prepopulate-passes", "--emit=llvm-bc", "-o", "w.bc", str(BINDINGS))
    names = defined(sh("llvm-dis-22", "w.bc", "-o", "-"))
    pats = [BENC, HELPERS["next_kv"], HELPERS["into_kv"]]
    fx = ["--func=" + n for n in names if any(re.search(p, n) for p in pats)]
    sh("llvm-extract-22", *fx, "w.bc", "-o", "a.bc")
    sh("llvm-extract-22", "--delete", *fx, "w.bc", "-o", "b.bc")
    for m in "ab":
        sh("opt-22", "-passes=thinlto-pre-link" + chr(60) + "O3" + chr(62), m + ".bc", "-o", m + "1.bc")
    sh("llvm-link-22", "a1.bc", "b1.bc", "-o", "m.bc")
    sh("opt-22", "-passes=thinlto" + chr(60) + "O3" + chr(62), "m.bc", "-o", "m1.bc")
    sh("llc-22", "-O3", "-relocation-model=pic", "-function-sections", "-trap-unreachable", "-no-trap-after-noreturn",
       "-filetype=obj", "m1.bc", "-o", "m.o")
    syms = [l.split() for l in sh("nm", "-S", "--defined-only", "m.o").splitlines()]
    print(f"bincode-fork write.rs (signing-bindings source), A = 4 encoders + next_kv + into_kv ({len(fx)} functions in A):")
    for name, pat, va, n in BCASES:
        t, best = L.target(va, n), None
        for p in syms:
            if len(p) == 4 and re.search(pat, p[3]):
                a = L.norm(sh("objdump", "-d", "--no-show-raw-insn", "-Mintel", "--section=.text." + p[3], "m.o").splitlines())
                r = difflib.SequenceMatcher(None, a, t, autojunk=False).ratio()
                if not best or r > best[0]:
                    best = (r, int(p[1], 16), p[3])
        print(f"  {name} {va:#x}: {best[1]}/{n} B ratio {best[0]:.4f}")
        for e in raw("m.o", name, re.escape(best[2]), va, n)[:1]:
            print("  " + e)

if __name__ == '__main__':
    main()
