"""Rebuild every serialization harness packet listed in packets.txt and capture its compiled objects.

  collect.py OUTDIR [LINE ...]

Each line of packets.txt (or each argument) is a packet name, optionally followed by the packet script to run
(default rebuild.py). A Python script runs under hook.py, with --rebuild, then without arguments if nothing was
captured, from the packet directory, then from the repository root if still nothing was captured, so
OUTDIR/<packet>[@script]/ holds every relocatable ELF object that the script read. A shell script runs from the
repository root, and every .o file under work/ written during the run is copied. Packets run one after the
other. Prints the exit status, run time and object count of each. A packet's own pass or fail does not matter
here: unwind.py re-identifies each codec by its code.
"""
import hashlib
import shutil
import subprocess
import sys
import time
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ITEMS = PACKET.parent
ROOT = ITEMS.parents[1]


def run_python(script, dump):
    r = None
    for cwd in (script.parent, ROOT):
        for extra in (['--rebuild'], []):
            r = subprocess.run([sys.executable, '-B', str(PACKET / 'hook.py'), str(dump), str(script)] + extra,
                               cwd=cwd, capture_output=True, text=True, timeout=1800)
            if list(dump.glob('*.o')):
                return r
    return r


def _snapshot(root):
    """{path: (mtime_ns, size)} for every .o under root, before a run."""
    if not root.is_dir():
        return {}
    snap = {}
    for p in root.rglob('*.o'):
        try:
            st = p.stat()
        except OSError:
            continue
        snap[p] = (st.st_mtime_ns, st.st_size)
    return snap

def run_shell(script, dump):
    work = ROOT / 'work'
    before = _snapshot(work)
    r = subprocess.run(['bash', str(script)], cwd=ROOT, capture_output=True, text=True, timeout=1800)
    for p in sorted(work.rglob('*.o')):
        st = p.stat()
        if before.get(p) == (st.st_mtime_ns, st.st_size):
            continue  # not written by this run (the old start-1 window also
            # captured the previous packet's last-second objects)
        # Parent-name + filename collided: work/a/deps/x.o and
        # work/b/deps/x.o both landed as deps-x.o, one overwriting the other.
        rel = str(p.relative_to(work))
        dest = dump / (hashlib.sha256(rel.encode()).hexdigest()[:12] + '-' + p.name)
        shutil.copy(p, dest)
    return r


def main():
    out = Path(sys.argv[1])
    lines = sys.argv[2:] or [l.strip() for l in (PACKET / 'packets.txt').read_text(encoding="utf-8").splitlines() if l.strip()]
    for line in lines:
        words = line.split()
        name, script = words[0], words[1] if len(words) > 1 else 'rebuild.py'
        dump = out / (name if script == 'rebuild.py' else name + '@' + script)
        dump.mkdir(parents=True, exist_ok=True)
        t = time.time()
        path = ITEMS / name / script
        r = run_shell(path, dump) if script.endswith('.sh') else run_python(path, dump)
        print('%s rc=%d %.0fs objects=%d' % (dump.name, r.returncode, time.time() - t, len(list(dump.glob('*.o')))),
              flush=True)


if __name__ == '__main__':
    main()
