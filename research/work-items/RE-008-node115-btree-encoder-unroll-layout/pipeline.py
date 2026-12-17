"""RE-008: replay the encoder through LLVM new-PM pipelines with opt-22/llc-22 (static; no captured binary is run).

Emits rustc 1.95.0 unoptimized bitcode (-C no-prepopulate-passes, opt-level 3) for the unchanged harness and
runs: P1 default<O3> (non-LTO), P2 thinlto-pre-link<O3> + thinlto<O3>, P5 thinlto-pre-link<O3> only,
P2-noipsccp (the dumped thinlto<O3> pipeline with ipsccp removed). For each it reports map/set size, the
normalized ratio against node #115, block-shape offsets (lto_probe.hits), whether the loop-invariant
root.is_some() flag test survives in the map encoder, and branch_weights on the runtime-unroll
prolog guards. It also bisects (-opt-bisect-limit) the first thinlto<O3> pass after which the flag test is gone.
Usage: python3 -B pipeline.py [workdir]
"""
import difflib, os, re, subprocess, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import layout as L
import lto_probe as P

def sh(*a):
    return subprocess.run(a, check=True, capture_output=True, text=True)

def opt(src, dst, passes, *extra):
    sh("opt-22", f"-passes={passes}", *extra, src, "-o", dst)

def obj(bc, o):
    sh("llc-22", "-O3", "-relocation-model=pic", "-function-sections", "-filetype=obj", bc, "-o", o)

def flag(o):
    sym = next(l.split()[2] for l in L.run("nm", "--defined-only", o).splitlines() if re.search(L.CASES[0][1], l))
    d = L.run("objdump", "-d", "--no-show-raw-insn", "-Mintel", "--section=.text." + sym, o)
    return len(re.findall(r"test\s+[a-z0-9]+,0x1\b", d))

def guards(bc):
    ll = L.run("llvm-dis-22", bc, "-o", "-")
    return sum(1 for l in ll.splitlines() if re.search(r"br i1 %lcmp\.mod\d*\.not,.*!prof", l))

def report(tag, bc, w):
    o = bc[:-3] + ".o"
    obj(bc, o)
    cols = []
    for name, pat, va, n in L.CASES:
        sym, size, a = L.compiled(o, pat)
        r = difflib.SequenceMatcher(None, a, L.target(va, n), autojunk=False).ratio()
        cols.append(f"{name} {size} B ratio {r:.4f} shape {P.hits(P.fn(o, pat))}")
    print(f"{tag}: " + "; ".join(cols) + f"; map flag tests {flag(o)}; weighted prolog guards {guards(bc)}", file=w)

def main():
    work = Path(sys.argv[1] if len(sys.argv) > 1 else L.ROOT / "work/re008-pipeline").resolve()
    work.mkdir(parents=True, exist_ok=True)
    os.chdir(work)
    Path("c.rs").write_text(L.SRC[0].read_text() + "\n" + L.SRC[1].read_text())
    fl = [f for f in L.FLAGS if f != "lto=off"][:-1]
    sh("rustc", "+1.95.0", *fl, "-C", "codegen-units=1", "-C", "no-prepopulate-passes", "--emit=llvm-bc", "-o", "u.bc", "c.rs")
    w = sys.stdout
    print("opt:", " ".join(L.run("opt-22", "--version").split()[:4]), file=w)
    opt("u.bc", "p1.bc", "default<O3>")
    report("P1 default<O3>", "p1.bc", w)
    opt("u.bc", "pre.bc", "thinlto-pre-link<O3>")
    report("P5 thinlto-pre-link<O3>", "pre.bc", w)
    opt("pre.bc", "p2.bc", "thinlto<O3>")
    report("P2 pre-link + thinlto<O3>", "p2.bc", w)
    pipe = sh("opt-22", "-passes=thinlto<O3>", "-print-pipeline-passes", "-disable-output", "pre.bc").stdout.strip()
    assert "ipsccp," in pipe
    opt("pre.bc", "noip.bc", pipe.replace("ipsccp,", "", 1))
    report("P2-noipsccp", "noip.bc", w)
    lo, hi = 0, 2000
    while hi - lo > 1:
        m = (lo + hi) // 2
        opt("pre.bc", "b.bc", "thinlto<O3>", f"-opt-bisect-limit={m}")
        obj("b.bc", "b.o")
        lo, hi = (m, hi) if flag("b.o") else (lo, m)
    names = sh("opt-22", "-passes=thinlto<O3>", f"-opt-bisect-limit={hi}", "-disable-output", "pre.bc").stderr
    last = [l for l in names.splitlines() if l.startswith("BISECT: running pass")][-1]
    print(f"first thinlto<O3> bisect index without the flag test: {hi} ({last.split(chr(41), 1)[1].strip()})", file=w)

if __name__ == "__main__":
    main()
