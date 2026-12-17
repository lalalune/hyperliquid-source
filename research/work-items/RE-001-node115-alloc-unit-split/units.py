#!/usr/bin/env python3
"""Show that the codegen-unit split decides the ring collector (README, Observation).

Builds programs wo and wn with 1, 2, 3 and 16 codegen units and prints the length and linkage of
<Vec<(u64, [u64; 2])> as SpecFromIterNested<_, vec_deque::IntoIter<_>>>::from_iter. Node 115 has 617 bytes at 0x2349c00
and 612 bytes at the copies around 0x3daa000. Usage: units.py DIR (build directory). Nothing is executed.
"""
import importlib.util
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("unit_split_rebuild", HERE / "rebuild.py")
rebuild = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rebuild)
MARK = ("21spec_from_iter_nested", "vec_deque9into_iter8IntoIter", "VecTyAyj2_E")


def main():
    out = Path(sys.argv[1]).resolve()
    for units in (1, 2, 3, 16):
        directory = out / ("u%d" % units)
        env = {**os.environ, "CARGO_TARGET_DIR": str(directory), "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": str(units),
               "RUSTFLAGS": "-Csymbol-mangling-version=v0 -Csave-temps"}
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "--bin", "wo", "--bin", "wn"],
                       cwd=HERE, env=env, check=True, capture_output=True)
        for job in ("wo", "wn"):
            found = []
            for path in sorted((directory / "release/deps").glob(job + "-*.o")):
                if path.read_bytes()[:4] != bytes([0x7f, 0x45, 0x4c, 0x46]):
                    continue
                obj = rebuild.rows.insert.Object(path)
                for name, kind, section, value, size in obj.symbols:
                    if kind == 2 and section and all(m in name for m in MARK):
                        found.append(size)
            print("codegen-units %2d program %s from_iter lengths %s" % (units, job, sorted(found) or "inlined"))


if __name__ == "__main__":
    main()
