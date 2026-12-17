#!/usr/bin/env python3
# RE-008 node 115: certificate-pair VecDeque encoder variants (partial, localizing). MIT.
# Static analysis of the captured ELF plus rustc builds of independent source. Nothing captured is executed.
import bisect, difflib, hashlib, re, shutil, struct, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BIN = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DEPTH = ROOT / "research/work-items/RE-008-node115-consensus-writer-depth"
BIND = ROOT / "research/work-items/RE-008-node115-consensus-signing-bindings"
PACKED = ROOT / "src/node115-certificate-caller/src/packed_time.rs"
SOURCE = "z_forks/bincode-fork/src/enc/write.rs"
FLAGS = ["rustc", "+1.95.0", "--target=x86_64-unknown-linux-gnu", "--edition=2021",
         "--crate-name", "cs_bincode_enc", "-Copt-level=3", "-Coverflow-checks=yes",
         "-Cllvm-args=-inline-cold-callsite-threshold=90", "-Zrandomize-layout", "-Zlayout-seed=10"]
NEW = {"count": 0x5827930, "buffer": 0x5827760}
OLD = {"count": 0x58275b0, "buffer": 0x58265d0}
TWINS = [(0x5827930, 0x5827ae0), (0x5827760, 0x5827110)]
CALLERS = [0x5ab7ae0, 0x5ab7ba0]

def sections(b):
    shoff, = struct.unpack_from("<Q", b, 0x28)
    shent, shnum, shstr = struct.unpack_from("<HHH", b, 0x3a)
    secs = [struct.unpack_from("<IIQQQQIIQQ", b, shoff + i * shent) for i in range(shnum)]
    so = secs[shstr][4]
    return {b[so + s[0]:b.index(b"\0", so + s[0])].decode(): s for s in secs}

def fdes(b, S):
    h = S[".eh_frame_hdr"]; off, addr = h[4], h[3]
    n, = struct.unpack_from("<I", b, off + 8)
    eh = S[".eh_frame"]; out = {}
    for i in range(n):
        pc = addr + struct.unpack_from("<i", b, off + 12 + 8 * i)[0]
        fa = addr + struct.unpack_from("<i", b, off + 16 + 8 * i)[0]
        fo = fa - eh[3] + eh[4]
        rng, = struct.unpack_from("<I", b, fo + 12)
        out[pc] = rng
    return out

def text(S):
    t = S[".text"]; return t[3], t[4], t[5]

def norm(lines, base, n):
    r = []
    for l in lines:
        m = re.match(r"\s+([0-9a-f]+):\t(.*)", l)
        if not m: continue
        s = re.sub(r"\x23.*|<[^>]*>", "", m.group(2)).strip()
        t = re.match(r"(j[a-z]+|call) +([0-9a-f]+)", s)
        if t:
            v = int(t.group(2), 16); s = t.group(1) + (" +%x" % (v - base) if base <= v < base + n else " X")
        r.append(re.sub(r"\[rip\+0x[0-9a-f]+\]", "[rip+R]", s))
    return r

def tdis(a, n):
    o = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-M", "intel", "--start-address=%d" % a,
                        "--stop-address=%d" % (a + n), str(BIN)], capture_output=True, text=True, check=True).stdout
    return o.splitlines()

def odis(path, sym):
    o = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-M", "intel", "--disassemble=" + sym, str(path)],
                       capture_output=True, text=True, check=True).stdout
    return norm(o.splitlines(), 0, 1 << 20)

def ratio(a, b):
    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()

def callees(a, n):
    out = []
    for l in tdis(a, n):
        m = re.search(r"\b(call|jmp) +(?:QWORD PTR \[rip\+0x[0-9a-f]+\] +\x23 )?([0-9a-f]{6,7})", l)
        if m:
            v = int(m.group(2), 16)
            if not a <= v < a + n: out.append(hex(v))
    return out

def harness(tmp, extra):
    d = tmp / SOURCE; d.parent.mkdir(parents=True, exist_ok=True)
    parts = [BIND / "write.rs", DEPTH / "writers.rs", DEPTH / "queues.rs"] + extra
    d.write_text("\n".join(p.read_text() for p in parts))
    shutil.copyfile(PACKED, d.with_name(PACKED.name))
    return d

def syms(path, pat):
    o = subprocess.run(["nm", str(path)], capture_output=True, text=True, check=True).stdout
    return [l.split()[2] for l in o.splitlines() if re.search(r" [tT] ", l) and re.search(pat, l)]

def main():
    b = BIN.read_bytes()
    assert hashlib.sha256(b).hexdigest() == SHA
    print("target sha256", SHA)
    S = sections(b); F = fdes(b, S)
    size = lambda a: F[a]
    print("== target FDE extents (eh_frame pc_range)")
    for a in sorted(set(list(NEW.values()) + list(OLD.values()) + [x for p in TWINS for x in p] + CALLERS)):
        print("  0x%x..0x%x %d B" % (a, a + size(a), size(a)))
    import json
    reg = {}
    idx = json.loads((ROOT / "research/byte-windows.json").read_text())
    for sh in idx["shards"]:
        for w in json.loads((ROOT / sh).read_text()).get("windows", []):
            reg[w["start"]] = w["id"]
    for w in idx.get("windows", []): reg[w["start"]] = w["id"]
    print("== registry (research/byte-windows.json and shards) by window start")
    for a in sorted(set(list(NEW.values()) + list(OLD.values()) + [x for p in TWINS for x in p] + CALLERS)):
        print("  0x%x: %s" % (a, reg.get(a, "not registered")))
    print("== normalized twin equality (rip displacements and branch targets relative)")
    for x, y in TWINS:
        print("  0x%x vs 0x%x: %s" % (x, y, "equal" if norm(tdis(x, size(x)), x, size(x)) == norm(tdis(y, size(y)), y, size(y)) else "differ"))
    print("== external call/jmp targets")
    for a in [0x5827930, 0x5827ae0, 0x58275b0, 0x5827760, 0x5827110, 0x58265d0] + CALLERS:
        print("  0x%x: %s" % (a, " ".join(callees(a, size(a)))))
    va, off, sz = text(S); st = sorted(F)
    want = set([0x5827930, 0x5827ae0, 0x5827760, 0x5827110, 0x5826990, 0x5828000] + CALLERS); hits = {t: [] for t in want}
    for m in re.finditer(b"[\xe8\xe9]", b[off:off + sz]):
        i = m.start(); r, = struct.unpack_from("<i", b, off + i + 1); t = va + i + 5 + r
        if t in want: hits[t].append("0x%x in FDE 0x%x" % (va + i, st[bisect.bisect_right(st, va + i) - 1]))
    print("== direct E8/E9 references (byte scan over .text, FDE-attributed)")
    for t in sorted(hits): print("  0x%x <- %s" % (t, "; ".join(hits[t]) or "none"))
    print("== builds (rustc 1.95.0, -Zrandomize-layout -Zlayout-seed=10, cg1, lto off, pie)")
    tbl = {k: norm(tdis(a, size(a)), a, size(a)) for k, a in list(NEW.items())}
    old = {k: norm(tdis(a, size(a)), a, size(a)) for k, a in list(OLD.items())}
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t); harness(tmp, [HERE / "variants.rs"])
        subprocess.run(FLAGS + ["-Ccodegen-units=1", "--crate-type=rlib", "-Crelocation-model=pie", "-Clto=off",
                        "--emit=obj=v.o", SOURCE], cwd=tmp, check=True, env={**__import__("os").environ, "RUSTC_BOOTSTRAP": "cs_bincode_enc"})
        cases = [("queues.rs VecDeque<Signed> (registered source)", r"vec_deque8VecDequeTAhj14_NtB.*9Signature"),
                 ("loop while-let newtype", r"12LoopWhileLet"), ("loop try_for_each newtype", r"11LoopTryFold"),
                 ("generic G<tuple>", r"_1GTAhj14_"), ("generic G<struct SV, sig@0>", r"_1GNtB6_2SVE"),
                 ("generic G<struct SA, sig@0x18>", r"_1GNtB6_2SAE"), ("generic G<P<A,B> generic struct, sig@0x18>", r"_1GINtB6_1P")]
        for label, pat in cases:
            for k, w in [("count", "10SizeWriter"), ("buffer", "9VecWriter")]:
                s = [x for x in syms(tmp / "v.o", pat) if w in x and "Encode6encode" in x]
                if not s: print("  %-44s %-6s no symbol" % (label, k)); continue
                a = odis(tmp / "v.o", s[0])
                print("  %-44s %-6s insns %3d  vs new 0x%x %d: %.4f  vs registered 0x%x %d: %.4f" % (
                    label, k, len(a), NEW[k], len(tbl[k]), ratio(a, tbl[k]), OLD[k], len(old[k]), ratio(a, old[k])))
    print("== civil rows: 0x5826990 (VecWriter) and 0x5828000 (SizeWriter), seed 10, cg1, lto off")
    CIV = {"count": 0x5828000, "buffer": 0x5826990}
    for k, a in CIV.items():
        print("  0x%x..0x%x %d B: %s; registry: %s" % (a, a + size(a), size(a), " ".join(callees(a, size(a))), reg.get(a, "not registered")))
    ct = {k: norm(tdis(a, size(a)), a, size(a)) for k, a in CIV.items()}
    with tempfile.TemporaryDirectory() as t:
        tmp = Path(t); harness(tmp, [HERE / "civil.rs"])
        subprocess.run(FLAGS + ["-Ccodegen-units=1", "--crate-type=rlib", "-Crelocation-model=pie", "-Clto=off",
                        "--emit=obj=c.o", SOURCE], cwd=tmp, check=True, env={**__import__("os").environ, "RUSTC_BOOTSTRAP": "cs_bincode_enc"})
        for label, pat in [("VecDeque<([u8; 20], Civil)>", r"vec_deque8VecDequeTAhj14_NtB.*5CivilE"),
                           ("G<struct CS>", r"_1GNtB6_2CSE"),
                           ("G<newtype CT>", r"_1GNtB6_2CTE"), ("VecDeque<([u8; 20], Ndt)>", r"vec_deque8VecDequeTAhj14_NtB.*3NdtE")]:
            for k, w in [("count", "10SizeWriter"), ("buffer", "9VecWriter")]:
                sy = [x for x in syms(tmp / "c.o", pat) if w in x and "Encode6encode" in x]
                if not sy: print("  %-30s %-6s no symbol" % (label, k)); continue
                a = odis(tmp / "c.o", sy[0])
                print("  %-30s %-6s insns %3d  vs 0x%x %d: %.4f" % (label, k, len(a), CIV[k], len(ct[k]), ratio(a, ct[k])))
    if "--sweep" in sys.argv:
        print("== CGU/LTO sweep of the registered source (cdylib roots, -Csave-temps, pic)")
        roots = "".join("\x23[no_mangle]\npub fn r_%s(d: &VecDeque<Signed>, e: &mut %s) -> Result<(), EncodeError> { %s(d, e) }\n" % (n, w, n)
                        for n, w in [("qc_count", "EncSize"), ("qc_buffer", "EncVec")])
        for lto, cg in [("off", 1), ("off", 16), ("thin", 1), ("thin", 2), ("thin", 16), ("fat", 1)]:
            with tempfile.TemporaryDirectory() as t:
                tmp = Path(t); d = harness(tmp, [])
                d.write_text(d.read_text().replace("\x23![forbid(unsafe_code)]", "", 1) + "\n" + roots)
                subprocess.run(FLAGS + ["-Ccodegen-units=%d" % cg, "--crate-type=cdylib", "-Crelocation-model=pic",
                                "-Clto=" + lto, "-Csave-temps", "--out-dir", "o", SOURCE], cwd=tmp, check=True,
                               capture_output=True, env={**__import__("os").environ, "RUSTC_BOOTSTRAP": "cs_bincode_enc"})
                for o in sorted((tmp / "o").glob("cs_bincode_enc.cs_bincode_enc*.o")):
                    for k, w in [("count", "SizeWriter"), ("buffer", "VecWriter")]:
                        for s in syms(o, r"VecDequeTAhj14_NtB.*9Signature.*" + w):
                            a = odis(o, s)
                            print("  lto=%-4s cg=%-2d %-6s insns %3d  vs new %.4f  vs registered %.4f" % (
                                lto, cg, k, len(a), ratio(a, tbl[k]), ratio(a, old[k])))

if __name__ == "__main__":
    main()
