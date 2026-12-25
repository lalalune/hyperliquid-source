"""Run a packet's own verify.py with Python temporary directories kept under W, then copy the ELF codegen objects
(*.o) that its build left there into OUT. This is the recipe for the objdirs of objects.json whose build is \"keep.py\".

  python3 keep.py W OUT research/work-items/<packet>/verify.py [verify.py arguments]

The verify script runs unchanged except that every tempfile.mkdtemp directory (also with dir=) is made in W and the cleanup of tempfile.TemporaryDirectory
and shutil.rmtree under W do nothing, so the objects survive. Its own result (pass or fail) is printed, not used.
"""
import runpy, shutil, sys, tempfile
from pathlib import Path

work, out, script = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(sys.argv[3]).resolve()
work.mkdir(parents=True, exist_ok=True)
out.mkdir(parents=True, exist_ok=True)
tempfile.tempdir = str(work)
real_mkdtemp = tempfile.mkdtemp
tempfile.mkdtemp = lambda suffix=None, prefix=None, dir=None: real_mkdtemp(suffix, prefix, str(work))
real_rmtree = shutil.rmtree


def keep_rmtree(path, *a, **k):
    if str(Path(path).resolve()).startswith(str(work)):
        return None
    return real_rmtree(path, *a, **k)


shutil.rmtree = keep_rmtree
tempfile.TemporaryDirectory.cleanup = lambda self: None
tempfile.TemporaryDirectory._cleanup = classmethod(lambda cls, *a, **k: None)
sys.argv = [str(script)] + sys.argv[4:]
sys.path.insert(0, str(script.parent))
status = 0
try:
    runpy.run_path(str(script), run_name="__main__")
except SystemExit as e:
    status = e.code
except Exception as e:
    status = "%s: %s" % (type(e).__name__, e)
n = 0
for path in sorted(work.rglob("*.o")):
    if path.is_file() and path.read_bytes()[:4] == b"\x7fELF":
        n += 1
        shutil.copy(path, out / ("%04d-%s" % (n, path.name)))
print("keep: verify status %r, %d ELF objects copied to %s" % (status, n, out), file=sys.stderr)
