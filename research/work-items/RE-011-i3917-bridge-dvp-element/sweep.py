"""Build probe/ at several codegen-unit counts and print the sizes of the dvp row writer and its caller.

The caller is the rmp-serde collect_seq that calls the row writer (target 0x413b940, 679 B). Never runs either ELF."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def sizes(binary):
    syms = []
    for line in subprocess.run(["nm", "-S", str(binary)], capture_output=True, text=True, check=True).stdout.splitlines():
        p = line.split()
        if len(p) == 4 and p[2] in "tT":
            syms.append((int(p[0], 16), int(p[1], 16), p[3]))
    dis = subprocess.run(["objdump", "-d", "--no-show-raw-insn", str(binary)], capture_output=True, text=True,
                         check=True).stdout
    starts = sorted(syms)

    def callers(va):
        out = set()
        for m in re.finditer(r"^\s*([0-9a-f]+):\s+call\s+%x " % va, dis, re.M):
            a = int(m.group(1), 16)
            out.add([s for s in starts if s[0] <= a][-1])
        return out
    rows = set()
    for e in [s for s in syms if "EthEventId" in s[2] and "9serialize" in s[2]]:
        for c in callers(e[0]):
            if "MaybeUnknownLengthCompound" in c[2]:
                for c2 in callers(c[0]):
                    rows.add((c[1], c2[1]))
    return sorted(rows)


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        for cg in [int(x) for x in (sys.argv[1:] or ["2", "3", "4", "5", "8", "16", "32"])]:
            env = dict(os.environ, CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(cg), CARGO_INCREMENTAL="0")
            subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "--manifest-path",
                            str(HERE / "probe/Cargo.toml"), "--target-dir", tmp], check=True, capture_output=True,
                           env=env)
            print("codegen-units %d: row writer / caller sizes %s" % (cg, sizes(Path(tmp) / "release/bridge_dvp_probe")))


if __name__ == "__main__":
    main()
