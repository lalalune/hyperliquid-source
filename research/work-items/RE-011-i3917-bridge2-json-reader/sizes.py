"""Build harness/ at several codegen-unit counts and print the size of the Bridge2 JSON reader in each band.

The reader is the function that calls the Bridge2 field-name visitor. Never runs either ELF."""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def reader(binary):
    syms = []
    for line in subprocess.run(["nm", "-S", str(binary)], capture_output=True, text=True, check=True).stdout.splitlines():
        p = line.split()
        if len(p) == 4 and p[2] in "tT":
            syms.append((int(p[0], 16), int(p[1], 16), p[3]))
    syms.sort()
    vis = [s for s in syms if "Bridge2" in s[2] and "FieldVisitor" in s[2] and "visit_str" in s[2]]
    if not vis:
        return "field visitor inlined"
    dis = subprocess.run(["objdump", "-d", "--no-show-raw-insn", str(binary)], capture_output=True, text=True,
                         check=True).stdout
    out = set()
    for m in re.finditer(r"^\s*([0-9a-f]+):\s+call\s+%x " % vis[0][0], dis, re.M):
        a = int(m.group(1), 16)
        out.add([s for s in syms if s[0] <= a][-1][1])
    return sorted(out)


def main():
    units = [int(x) for x in (sys.argv[1:] or ["1", "2", "3", "4", "8", "12", "16", "32"])]
    (ROOT / "work").mkdir(exist_ok=True)
    for cg in units:
        for band in ([], ["--features", "second"]):
            with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
                env = dict(os.environ, CARGO_PROFILE_RELEASE_CODEGEN_UNITS=str(cg), CARGO_INCREMENTAL="0")
                subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-p",
                                "alt_trading_json_decode_bin", "--manifest-path", str(HERE / "harness/Cargo.toml"),
                                "--target-dir", tmp] + band, check=True, capture_output=True, env=env)
                print("codegen-units %d %s: Bridge2 reader sizes %s" % (cg, "second" if band else "first", reader(
                    Path(tmp) / "release/alt_trading_json_decode_bin")), flush=True)


if __name__ == "__main__":
    main()
