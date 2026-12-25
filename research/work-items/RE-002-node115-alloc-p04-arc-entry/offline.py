"""Write the raw log behind every number in README.md: build, replay, test, a codegen-unit sweep and a one-crate control.

Usage: python3 -B research/work-items/RE-002-node115-alloc-p04-arc-entry/offline.py DIR  (DIR: scratch build directory)
"""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DIR = Path(sys.argv[1]).resolve()
NOISE = re.compile(r"^\s*(Compiling|warning|-->|\||=|\d+ \||help|Finished|\.\.\.)")


def run(*args, cwd=ROOT, env=None):
    print("$", *[str(a).replace(str(DIR), "DIR") for a in args])
    out = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True)
    for line in (out.stdout+out.stderr).splitlines():
        if line.strip() and not NOISE.match(line):
            print(line.replace(str(ROOT)+"/", "").replace(str(DIR), "DIR"))
    print("exit", out.returncode)
    print()


def copy_of(name):
    copy = DIR/name
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("*.bin", "*.json", "*.log", "__pycache__"))
    main = copy/"bin/src/main.rs"
    main.write_text(main.read_text().replace("../../../", str(HERE.parent)+"/"))
    return copy


def build(copy):
    env = {**os.environ, "CARGO_TARGET_DIR": str(copy/"t"), "RUSTFLAGS": "-Csymbol-mangling-version=v0 -Csave-temps"}
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "-p", "arc-entry-probe"], cwd=copy,
                   env=env, check=True, capture_output=True)
    found = []
    for obj in sorted((copy/"t/release/deps").glob("arc_entry_probe-*.o")):
        for line in subprocess.run(["nm", "-S", "--defined-only", obj], capture_output=True, text=True).stdout.splitlines():
            f = line.split()
            if not (len(f) == 4 and "11VacantEntry" in f[3] and "5Inner" in f[3] and "12insert_entry" in f[3]
                    and "insert_recursing" not in f[3]):
                continue
            dis = subprocess.run(["objdump", "--reloc", "--disassemble="+f[3], obj], capture_output=True, text=True).stdout
            calls = [x for x in dis.splitlines() if "9drop_slow" in x and "R_X86_64" in x]
            found.append("%d bytes, drop_slow relocations: GOT %d, direct %d" % (
                int(f[1], 16), sum("GOTPCREL" in x for x in calls), sum("PLT32" in x for x in calls)))
    return found or ["inlined"]


rel = str(HERE.relative_to(ROOT))
run("rustc", "+1.95.0", "-V")
run("python3", "-B", rel+"/rebuild.py", "--build", DIR/"probe")
run("python3", "-B", rel+"/rebuild.py")
run("python3", "-B", "-m", "unittest", "tests.test_node115_alloc_p04_arc_entry")

print("== codegen-unit sweep: VacantEntry::insert_entry length and Arc::drop_slow calls (node: 383 bytes at 0x51f01c0, 2 GOT calls)")
for units in (1, 2, 4, 6, 8, 16):
    copy = copy_of(f"cgu{units}")
    (copy/"Cargo.toml").write_text((copy/"Cargo.toml").read_text().replace("codegen-units = 6", f"codegen-units = {units}"))
    print("codegen-units", units, *build(copy))
    shutil.rmtree(copy)

print("== control: Inner defined in the probe crate itself (one crate, no upstream instance of Arc<Inner>::drop_slow)")
copy = copy_of("one-crate")
main = copy/"bin/src/main.rs"
main.write_text(main.read_text().replace("arc_entry_up::Inner", "crate::Inner")+"pub struct Inner(pub [u64; 4]);\n")
print("one crate", *build(copy))
shutil.rmtree(copy)
