#!/usr/bin/env python3
"""rebuild.py: make every table of this packet again from the binary and the registry of this checkout, check them, and write offline.log and MANIFEST.sha256.

One command after any owner change or new window. It needs about 1 GB of memory; the scan of the binary is made once and kept in work/. New code, MIT."""
import hashlib, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
STEPS = [('scan.py',), ('inventory.py', '--write'), ('measure.py', '--write'), ('operands.py', '--write'), ('inventory.py', '--check'), ('measure.py', '--check'), ('operands.py', '--check')]


def main():
    log = ''
    for step in STEPS:
        if step == ('scan.py',):
            sys.path.insert(0, str(HERE))
            import scan
            if scan.CACHE.is_file():
                continue
        r = subprocess.run([sys.executable, '-B', *step], cwd=HERE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        print('$ python3 %s\n%s' % (' '.join(step), r.stdout if '--check' in step or r.returncode else 'done\n'), flush=True)
        if r.returncode:
            raise SystemExit(r.returncode)
        if '--check' in step:
            log += '$ python3 %s\n%s' % (' '.join(step), r.stdout)
    (HERE / 'offline.log').write_text(log, encoding="utf-8")
    names = sorted(p.name for p in HERE.iterdir() if p.is_file() and p.name != 'MANIFEST.sha256')
    (HERE / 'MANIFEST.sha256').write_text(''.join('%s  %s\n' % (hashlib.sha256((HERE / n).read_bytes()).hexdigest(), n) for n in names), encoding="utf-8")


if __name__ == '__main__':
    main()
