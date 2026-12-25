#!/usr/bin/env python3
"""Compare node #115 0x2cfe100..0x2cfe3e2 and 0x2e45a40..0x2e4600d with the WithRejection<Json<InfoRequest>, Rej> and
Json<InfoRequest> from_request polls
that rustc 1.95.0 builds from harness/ (axum 0.6.20, axum-extra 0.8.0, async-trait 0.1.83, hyper 0.14.29).

Usage (repository root): python3 compare.py OUT_DIR   builds harness/ into OUT_DIR (cargo --locked) and compares.
Prints instruction counts, the normalised diff (addresses and displacements of 5+ hex digits removed) and the
node instructions the README cites. Static only: the node binary is read, never run.
"""
import difflib, os, re, subprocess, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
TARGETS = [(0x2cfe100, 0x2cfe3e2, re.compile(r"^<axum_extra::extract::with_rejection::WithRejection<E,R> as axum_core::extract::FromRequest<S,B>>::from_request::\{\{closure\}\}")),
           (0x2e45a40, 0x2e4600d, re.compile(r"^<axum::json::Json<T> as axum_core::extract::FromRequest<S,B>>::from_request::\{\{closure\}\}"))]
INSN = re.compile(r"^ *[0-9a-f]+:\t")
HEX5 = re.compile(r"(0x)?[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]+")
FACT = re.compile(r",0x110$|,0x240$|0x128\]|0x129\]|movabs|6453150|6450470")


def norm(lines):
    out = []
    for line in lines:
        line = INSN.sub("", line)
        line = re.sub(r"<[^>]*>", "", line)
        line = re.sub(r"#.*", "", line)
        out.append(HEX5.sub("", line).rstrip())
    return out


def dis(path, start, end):
    txt = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-M", "intel", "--start-address=%#x" % start,
                          "--stop-address=%#x" % end, str(path)], capture_output=True, text=True, check=True).stdout
    return [line for line in txt.splitlines() if INSN.match(line)]


def main():
    out = Path(sys.argv[1]).resolve()
    env = dict(os.environ, CARGO_TARGET_DIR=str(out), CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--release", "--manifest-path",
                    str(HERE / "harness/Cargo.toml")], env=env, check=True)
    exe = out / "release/wrx"
    rows = [r.split() for r in subprocess.run(["nm", "-S", "-C", str(exe)], capture_output=True, text=True).stdout.splitlines()]
    for start, end, sym in TARGETS:
        hits = [r for r in rows if len(r) >= 4 and sym.search(" ".join(r[3:]))]
        assert len(hits) == 1, hits
        cs, csz = int(hits[0][0], 16), int(hits[0][1], 16)
        n, c = dis(NODE, start, end), dis(exe, cs, cs + csz)
        print("== " + " ".join(hits[0][3:]))
        print("node  %#x %d B %d insns" % (start, end - start, len(n)))
        print("built %#x %d B %d insns" % (cs, csz, len(c)))
        d = list(difflib.unified_diff(norm(n), norm(c), "node", "built", n=0, lineterm=""))
        print("diff lines", len(d))
        print("\n".join(d))
        if start == 0x2cfe100:
            print("node facts:")
            for line in n:
                if FACT.search(line.split("#")[0].rstrip()) or "6453150" in line or "6450470" in line:
                    print(re.sub(r"\s+", " ", line.strip()))

if __name__ == "__main__":
    main()
