"""Static #115 full rehash body and native differential. Run from root."""
import importlib.util
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("removal", here.parent/"inner-remove-i3918/replay.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
va = 0x5be0cb0
import contextlib, io
with contextlib.redirect_stdout(io.StringIO()) as log:
    target = r.target(va, va+807, [(0x5be1338, va), (0x5be177d, va), (0x5be0fc4, 0x5be1020)])
linked = Path("research/work-items/RE-002-node115-hashbrown-revm-context-link/linked-code.bin")
prior = linked.read_bytes()[3348:3348+807]
assert r.digest(prior) == "223427b25101b8c5c63c6102df06b19028db26359e2c54238bc02ef1ba99b485"
print("prior RE-002 linked comparison", r.digest(prior))
r.controls(prior, target)
print("\n".join(line.rstrip() for line in log.getvalue().splitlines()))
image = r.B.read_bytes()
for start, end, dest in [(0x5be0d0f, 0x5be0d17, 0x454f80),
                         (0x5be0d5d, 0x5be0d65, 0x454f80),
                         (0x5be0d7f, 0x5be0d85, 0x64df568)]:
    ref = image[start-4096:end-4096]
    assert end + int.from_bytes(ref[-4:], "little", signed=True) == dest
    print(hex(start), ref.hex(), hex(dest))
constant = image[0x454f80:0x454f90]
assert constant == bytes([128])*16
print("rodata", constant.hex())
row, = [x for x in r.run("readelf", "-rW", r.B).splitlines() if x.startswith("00000000064df568 ")]
assert "R_X86_64_GLOB_DAT" in row and "memmove@GLIBC_2.2.5" in row
print(row)


def compare(d, change=None):
    for name in ("lib", "rehash", "release", "compact", "reserve"):
        shutil.copyfile(r.S.parent/(name+".rs"), d/(name+".rs"))
    if change:
        old, new = change
        src = (d/"compact.rs").read_text(encoding="utf-8")
        assert src.count(old) == 1
        (d/"compact.rs").write_text(src.replace(old, new), encoding="utf-8")
    args = ["rustc", "--edition=2024", "-O"]
    lib = d/"libmodel.rlib"
    r.run(*args, "--crate-type=lib", "--crate-name=model", d/"lib.rs", "-o", lib)
    r.run(*args, "--extern", f"model={lib}", here/"differential.rs", "-o", d/"diff")
    check = subprocess.run([d/"diff"], capture_output=True, text=True, timeout=15)
    if change:
        assert check.returncode == 101 and "assertion" in check.stderr, check.stderr[:300]
        print("rejected", change, check.stderr.splitlines()[0].split("differential.rs")[-1])
    else:
        assert check.returncode == 0, check.stderr[:300]
        print(check.stdout.strip())
        return check.stdout


with TemporaryDirectory(dir="work") as a, TemporaryDirectory(dir="work") as b:
    assert compare(Path(a)) == compare(Path(b))
for change in [("start + stride", "start + GROUP + (stride & 0)"),
               ("rows.swap(dst, current);", "rows[dst] = rows[current]; break;"),
               ("word(24)", "word(16)"), ("h >> 57", "h >> 58"),
               ("group(current) == group(dst)", "current == dst && group(current) == group(dst)")]:
    with TemporaryDirectory(dir="work") as tmp:
        compare(Path(tmp), change)
