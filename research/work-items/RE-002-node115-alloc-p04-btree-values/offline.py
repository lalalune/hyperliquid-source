"""Write the raw log behind every number in README.md: build, compare, replay, test, discovery, negative layouts.

Usage: python3 -B research/work-items/RE-002-node115-alloc-p04-btree-values/offline.py DIR  (DIR: scratch build directory)
"""
import importlib.util
from pathlib import Path
import re
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
DIR = Path(sys.argv[1]).resolve()
NOISE = re.compile(r"^\s*(Compiling|warning|-->|\||=|\d+ \||help)")


def run(*args, cwd=ROOT, env=None):
    print("$", *[str(a).replace(str(DIR), "DIR") for a in args])
    out = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True)
    for line in (out.stdout+out.stderr).splitlines():
        if line.strip() and not NOISE.match(line):
            print(line.replace(str(ROOT)+"/", "").replace(str(DIR), "DIR"))
    print("exit", out.returncode)
    print()


rel = str(HERE.relative_to(ROOT))
run("python3", "-B", rel+"/rebuild.py", "--build", DIR/"probe")
run("python3", "-B", rel+"/rebuild.py", "--compare-builds", DIR/"probe")
run("python3", "-B", rel+"/rebuild.py")
run("python3", "-B", "-m", "unittest", "tests.test_node115_alloc_p04_btree_values")

print("== discovery: every free FDE that a function of both builds equals (records.json keeps every one)")
spec = importlib.util.spec_from_file_location("packet", HERE/"rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
target = packet.insert.Target()
names, rejected = packet.rows.discover(target, packet.functions(DIR/"probe"))
for start in sorted(names):
    print(hex(start), target.fdes[start]["end"]-start, packet.kind(names[start]))
for row in rejected:
    print("rejected", *row)
print()

print("== value layouts for the 1-byte key that do not give the node body (insert_recursing; node 3711 bytes for the u8 key, 3569 for the sender row)")
copy = DIR/"negative"
shutil.rmtree(copy, ignore_errors=True)
shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("*.bin", "*.json", "*.log", "__pycache__"))
lib = (copy/"src/lib.rs").read_text()
extra = "".join(f"        u8 =" + chr(62) + f" {v};\n" for v in (
    "Two" + chr(60) + "Option" + chr(60) + "u64" + chr(62) + ", OutOfLine" + chr(60) + "74" + chr(62) + chr(62),
    "Three" + chr(60) + "Option" + chr(60) + "u64" + chr(62) + ", String, OutOfLine" + chr(60) + "71" + chr(62) + chr(62),
    "Four" + chr(60) + "Option" + chr(60) + "u64" + chr(62) + ", Vec" + chr(60) + "u64" + chr(62) + ", String, Words" + chr(60) + "68" + chr(62) + chr(62)))
print(extra, end="")
sender = "        Bytes" + chr(60) + "20" + chr(62) + " =" + chr(62) + " Two" + chr(60) + "tokio::sync::mpsc::Sender" + chr(60) + "u64" + chr(62) + ", u64" + chr(62) + ";\n"
print(sender, end="")
extra += sender
lib = lib.replace("        u8 =", extra + "        u8 =", 1).replace("../../RE-001-node115-alt-l1map-rows", str(HERE.parent/"RE-001-node115-alt-l1map-rows"))
(copy/"src/lib.rs").write_text(lib)
toml = (copy/"Cargo.toml").read_text().replace("../../../src", str(ROOT/"src"))
(copy/"Cargo.toml").write_text(toml)
env = {**packet.os.environ, "CARGO_TARGET_DIR": str(copy/"t"), "RUSTFLAGS": "-Csymbol-mangling-version=v0 -Csave-temps"}
subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--bins"], cwd=copy, env=env, check=True, capture_output=True)
seen = set()
for obj in sorted((copy/"t/release/deps").glob("btree_owned_values_probe-*.o")):
    for line in subprocess.run(["nm", "-S", "--defined-only", obj], capture_output=True, text=True).stdout.splitlines():
        f = line.split()
        if len(f) == 4 and "16insert_recursing" in f[3] and "insert_entry0" in f[3] and ("11VacantEntryh" in f[3] or "6SenderyEyE" in f[3]):
            seen.add((int(f[1], 16), f[3][:f[3].index("16insert_recursing")][-140:]))
for size, name in sorted(seen):
    print(size, "...", name)
shutil.rmtree(copy)

print()
print("== removal layouts that do not give the node bodies (remove_leaf_kv; node 3195 bytes for 0x4d2ec40, 3110 for 0x4d1c300)")
copy = DIR/"negative-removal"
shutil.rmtree(copy, ignore_errors=True)
shutil.copytree(HERE, copy, ignore=shutil.ignore_patterns("*.bin", "*.json", "*.log", "__pycache__"))
lt, gt = chr(60), chr(62)
lines = (
    "call::tree_retain::" + lt + "u64, Words" + lt + "6" + gt + gt,
    "call::tree_remove::" + lt + "u64, Words" + lt + "6" + gt + gt,
    "call::tree_retain::" + lt + "Words" + lt + "4" + gt + ", Two" + lt + "Vec" + lt + "Words" + lt + "4" + gt + gt + ", OutOfLine" + lt + "44" + gt + gt + gt,
)
calls = "".join("    black_box(" + c + " as *const ());\n" for c in lines)
print(calls, end="")
remove = "    pub fn tree_remove" + lt + "K: Ord, V" + gt + "(tree: &mut BTreeMap" + lt + "K, V" + gt + ", key: &K) -" + gt + " Option" + lt + "V" + gt + " {\n        tree.remove(key)\n    }\n"
lib = (copy/"src/lib.rs").read_text()
lib = lib.replace("pub fn entries() {\n", "pub fn entries() {\n" + calls, 1).replace("    pub fn tree_retain", remove + "    pub fn tree_retain", 1)
lib = lib.replace("../../RE-001-node115-alt-l1map-rows", str(HERE.parent/"RE-001-node115-alt-l1map-rows"))
(copy/"src/lib.rs").write_text(lib)
(copy/"Cargo.toml").write_text((copy/"Cargo.toml").read_text().replace("../../../src", str(ROOT/"src")))
env = {**packet.os.environ, "CARGO_TARGET_DIR": str(copy/"t"), "RUSTFLAGS": "-Csymbol-mangling-version=v0 -Csave-temps"}
subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--bins"], cwd=copy, env=env, check=True, capture_output=True)
seen = set()
for obj in sorted((copy/"t/release/deps").glob("btree_owned_values_probe-*.o")):
    for line in subprocess.run(["nm", "-S", "--defined-only", obj], capture_output=True, text=True).stdout.splitlines():
        f = line.split()
        if len(f) == 4 and "14remove_leaf_kv" in f[3]:
            i = f[3].index("14remove_leaf_kv")
            seen.add((int(f[1], 16), f[3][max(0, i-90):i], "retain" if "ExtractIf" in f[3] else "remove"))
for size, name, caller in sorted(seen):
    print(size, caller, "...", name)
shutil.rmtree(copy)
