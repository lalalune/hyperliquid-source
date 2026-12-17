'''Rebuild the source variants in variants.json and report the wrapper and caller state.

Run from the checkout root. BASE is the source each variant edits: the
constructor packet's ip_semaphore.rs before this change (sha256 in
offline.log). Copies of the three packets go to work/lsv (same depth as
research/work-items, so the relative path dependencies still resolve).
'''
import json, pathlib, shutil, subprocess, sys

ROOT = pathlib.Path('research/work-items')
OUT = pathlib.Path('work/lsv')
NAMES = ['RE-012-node115-ip-semaphore-constructor', 'RE-012-node115-lock-site-wrapper', 'RE-012-node115-tcp-stream-polls']


def run(cmd):
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True).stdout


def main():
    base, table = pathlib.Path(sys.argv[1]).read_text(), json.load(open(sys.argv[2]))
    OUT.mkdir(parents=True, exist_ok=True)
    for n in NAMES:
        shutil.rmtree(OUT / n, ignore_errors=True)
        shutil.copytree(ROOT / n, OUT / n, ignore=shutil.ignore_patterns('target', '__pycache__'))
    src = OUT / NAMES[0] / 'net-utils/src/ip_semaphore.rs'
    for name in sys.argv[3:] or list(table):
        text = base
        for old, new in table[name]:
            assert text.count(old) == 1, (name, old)
            text = text.replace(old, new)
        src.write_text(text)
        build = run(['sh', str(OUT / NAMES[0] / 'build.sh'), str(OUT / 'target')])
        if 'Finished' not in build:
            print(name, '| build failed'); continue
        w = run(['python3', str(OUT / NAMES[1] / 'check.py'), str(OUT / 'target')]).strip().splitlines()
        c = run(['python3', str(OUT / NAMES[0] / 'check.py'), str(OUT / 'target')]).splitlines()
        wrapper = w[0] if w and w[0].startswith('0x') else w[-1] if w else '?'
        caller = [l for l in c if '4770f40' in l]
        print(name, '| wrapper:', wrapper, '| caller:', caller[0] if caller else c[-1:])


if __name__ == '__main__':
    main()
