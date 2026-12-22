"""Rebuild every serialization harness packet listed in packets.txt and capture its compiled objects.

  collect.py OUTDIR [PACKET ...]

Runs each packet's own rebuild.py with --rebuild, then without arguments if nothing was captured, from the
packet directory, then from the repository root if still nothing was captured, under hook.py, one after the other,
so OUTDIR/<packet>/ holds every relocatable ELF object that the rebuild read. Prints the exit status, run time and
object count of each packet. A packet's own pass or fail does not matter here: unwind.py re-identifies each
codec by its code.
"""
import subprocess
import sys
import time
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ITEMS = PACKET.parent


def main():
    out = Path(sys.argv[1])
    names = sys.argv[2:] or [l.strip() for l in (PACKET / 'packets.txt').read_text().splitlines() if l.strip()]
    for name in names:
        script = ITEMS / name / 'rebuild.py'
        dump = out / name
        dump.mkdir(parents=True, exist_ok=True)
        t = time.time()
        for cwd in (script.parent, ITEMS.parents[1]):
            for extra in (['--rebuild'], []):
                r = subprocess.run([sys.executable, '-B', str(PACKET / 'hook.py'), str(dump), str(script)] + extra,
                                   cwd=cwd, capture_output=True, text=True, timeout=1800)
                if list(dump.glob('*.o')):
                    break
            if list(dump.glob('*.o')):
                break
        print('%s rc=%d %.0fs objects=%d' % (name, r.returncode, time.time() - t, len(list(dump.glob('*.o')))),
              flush=True)


if __name__ == '__main__':
    main()
