"""Build the rayon 1.10.0 experiment offline and compare its Folder::consume_iter instance with 0x3713300.

Static only. Requires rayon 1.10.0, rayon-core 1.12.1 and their locked
dependencies in the local cargo registry (cargo fetch once with network).
"""
import glob, shutil, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
g = dict(__file__=str(HERE / "variants.py"), __name__="variants")
exec(compile((HERE / "variants.py").read_text().replace("\nmain()\n", "\n"), "variants.py", "exec"), g)
PATTERN = "5rayon4iter8plumbing6Folder12consume_iter"


def main():
    print(g["SHA"], subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    print(subprocess.check_output(["cargo", "+1.95.0", "--version"], text=True).strip())
    tgt = g["norm"](g["disasm"](g["ELF"], ["--start-address=%#x" % g["START"], "--stop-address=%#x" % g["END"]]))
    with tempfile.TemporaryDirectory() as d:
        d = Path(d)
        shutil.copytree(HERE / "rayon", d / "p")
        (d / "p/src/tags.rs").write_text(g["tags"]())
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=d / "p", check=True,
                       env=dict(__import__("os").environ, CARGO_TARGET_DIR=str(d / "t"), RUSTFLAGS="--cap-lints=allow"))
        (d / "o").mkdir()
        subprocess.run(["ar", "x", str(d / "t/release/libnode115_collector_rayon.a")], cwd=d / "o", check=True)
        found = []
        for o in sorted(glob.glob(str(d / "o/node115_collector_rayon-*.o"))):
            for r in [l.split() for l in subprocess.check_output(["nm", "-S", "--defined-only", o], text=True).splitlines()]:
                if len(r) == 4 and PATTERN in r[3]:
                    found.append((o, int(r[1], 16), r[3]))
        print("instances", len(found))
        for o, size, sym in found:
            cand = g["norm"](g["disasm"](o, ["--disassemble=" + sym]))
            changed, mn, ops = g["compare"](tgt, cand)
            print("rayon Folder::consume_iter %d bytes %d ins vs target %d bytes %d ins; changed-ins %d; mnemonic-sequence changes %d"
                  % (size, len(cand), g["END"] - g["START"], len(tgt), changed, mn))
            for _, i1, i2, j1, j2 in ops:
                for x in tgt[i1:i2]:
                    print("  -", x)
                for x in cand[j1:j2]:
                    print("  +", x)


main()
