"""RE-008: is the tail-duplicated init_front exit a pipeline effect (ThinLTO/fat LTO) rather than PGO?

Static only. (1) Counts raw-equal node #115 windows in research/catalogue/byte-coverage.json that contain the
target out-of-line 18-byte block shape `mov r,r2; cmp r2,8; jae rel32; jmp rel32`. (2) Builds the unchanged
encoder harness as a cargo lib + bin with the release profile of the Wave 20 sysroot-mono harness
(opt-level 3, overflow-checks, lto thin or fat, -C save-temps) and reports, for the post-LTO objects, the
encoder size, the normalized instruction ratio against the target and the byte offsets of that block shape.
Usage: python3 -B lto_probe.py [workdir]
"""
import bisect, difflib, glob, hashlib, json, os, re, subprocess, sys
from collections import Counter
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import layout as L
ROOT = L.ROOT
PAT = re.compile(rb"([\x48\x49\x4c\x4d])\x89([\xc0-\xff])([\x48\x49])\x83([\xf8-\xff])\x08\x0f\x83(....)\xe9(....)", re.S)
MAIN = """use cs_bincode_enc::*;
fn main() {
    let a: fn(&std::collections::BTreeMap<[u8; 20], u64>, &mut EncVec) -> Result<(), EncodeError> = write_tree;
    let b: fn(&std::collections::BTreeSet<[u8; 20]>, &mut EncVec) -> Result<(), EncodeError> = write_set;
    println!("{:?}", std::hint::black_box((a as usize, b as usize)));
}
"""

def hits(b, base=0):
    out = []
    for m in PAT.finditer(b):
        rex, modrm, rex2, cm = m.group(1)[0], m.group(2)[0], m.group(3)[0], m.group(4)[0]
        if ((modrm >> 3) & 7) | ((rex & 4) << 1) == (cm & 7) | ((rex2 & 1) << 3):
            out.append(base + m.start())
    return out

def census(w):
    data = L.BIN.read_bytes()
    assert hashlib.sha256(data).hexdigest() == L.SHA
    text = sorted(hits(data[0x1418300:0x1418300 + 0x4fd7700], 0x1419300))
    print(f"target .text block-shape hits: {len(text)}", file=w)
    for name, pat, va, n in L.CASES:
        print(f"  {name} 0x{va:x}: offsets {[h - va for h in text if va <= h < va + n]}", file=w)
    cov = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_text())
    c = Counter()
    for x in cov["windows"]:
        if x.get("bytes") and x.get("raw_equal_bytes") == x["bytes"]:
            i = bisect.bisect_left(text, x["start"])
            if i < len(text) and text[i] < x["end"]:
                c[x.get("source_kind")] += 1
    print(f"raw-equal windows containing the shape: {sum(c.values())}", file=w)
    for k, v in sorted(c.items(), key=lambda kv: (-kv[1], str(kv[0])))[:8]:
        print(f"  {v:4d} {k}", file=w)

def fn(o, rx):
    for l in L.run("nm", "-S", "--defined-only", o).splitlines():
        p = l.split()
        if len(p) == 4 and re.search(rx, p[3]):
            L.run("objcopy", "-O", "binary", "--only-section=.text." + p[3], o, o + ".fn")
            return Path(o + ".fn").read_bytes()

def build(work, lto, cg, w):
    ws = work / "ws"
    (ws / "lib/src").mkdir(parents=True, exist_ok=True)
    (ws / "bin/src").mkdir(parents=True, exist_ok=True)
    (ws / "Cargo.toml").write_text("[workspace]\nmembers = [\"lib\", \"bin\"]\nresolver = \"2\"\n[profile.release]\n"
                                   f"opt-level = 3\noverflow-checks = true\nlto = \"{lto}\"\n")
    (ws / "lib/Cargo.toml").write_text("[package]\nname = \"cs_bincode_enc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n")
    (ws / "bin/Cargo.toml").write_text("[package]\nname = \"cs_bin\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"
                                       "[dependencies]\ncs_bincode_enc = { path = \"../lib\" }\n")
    (ws / "lib/src/lib.rs").write_text(L.SRC[0].read_text() + "\n" + L.SRC[1].read_text())
    (ws / "bin/src/main.rs").write_text(MAIN)
    tdir = work / f"t-{lto}-{cg}"
    env = dict(os.environ, CARGO_TARGET_DIR=str(tdir), RUSTFLAGS=f"-C save-temps -C codegen-units={cg}")
    subprocess.run(["cargo", "+1.95.0", "build", "--manifest-path", str(ws / "Cargo.toml"), "--release",
                    "--target", "x86_64-unknown-linux-gnu", "--offline", "-q"], check=True, env=env)
    objs = sorted(glob.glob(str(tdir / "x86_64-unknown-linux-gnu/release/deps/cs_bin-*.rcgu.o")))
    for name, pat, va, n in L.CASES:
        for o in objs:
            b = fn(o, pat)
            if b is None:
                continue
            a = L.compiled(o, pat)[2]
            r = difflib.SequenceMatcher(None, a, L.target(va, n), autojunk=False).ratio()
            print(f"lto={lto} cg{cg} {name}: {len(b)} B / {n} B; ratio {r:.4f}; block-shape offsets {hits(b)}", file=w)
            break

def main():
    work = Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "work/re008-lto-probe").resolve()
    work.mkdir(parents=True, exist_ok=True)
    w = sys.stdout
    census(w)
    os.chdir(work)
    (work / "c.rs").write_text(L.SRC[0].read_text() + "\n" + L.SRC[1].read_text())
    L.run("rustc", "+1.95.0", *L.FLAGS, "--emit=obj", "-o", "c.o", "c.rs")
    print("non-LTO rustc object (layout.py flags): block-shape offsets", [hits(fn("c.o", p)) for _, p, _, _ in L.CASES], file=w)
    for lto, cg in (("thin", 1), ("thin", 16), ("fat", 1)):
        build(work, lto, cg, w)

if __name__ == "__main__":
    main()
