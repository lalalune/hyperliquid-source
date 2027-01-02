"""Rebuild the #115 RW action closure 0x4772530 under source variants and report extent, frame and normalized diff lines."""
import argparse
import difflib
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / 'src/net-utils/src/rw_lock/profiles.rs'
BUILD = ROOT / 'research/work-items/RE-012-node115-rw-observers/build.py'
BINARY = ROOT / 'artifacts/node/115/hl-node'
START, END = 0x4772530, 0x47729e3
MARK_A = '        let key = format!'
MARK_B = '        Observer::new(false, &format!("profiled_rw_lock/{name}/{key}")'


def norm(text):
    out = []
    for line in text.splitlines():
        m = re.match(r'^\s*[0-9a-f]+:\t(.*)$', line)
        if not m:
            continue
        ins = re.sub(r' *<[^>]*>', '', m.group(1))
        ins = re.sub(r'\[rip\+0x[0-9a-f]+\]', '[rip+X]', ins)
        ins = re.sub(chr(32) + '*' + chr(35) + '.*', '', ins)
        ins = re.sub(r'^(call|jmp|j[a-z]+) +[0-9a-f]+$', r'\1 L', ins).rstrip()
        if ins:
            out.append(ins)
    return out


def target():
    text = subprocess.run(['objdump', '-d', '-Mintel', '--no-show-raw-insn', f'--start-address={START}',
                           f'--stop-address={END}', str(BINARY)], check=True, capture_output=True, text=True).stdout
    return norm(text)


def rebuilt(messages, work):
    shutil.rmtree(work, ignore_errors=True)
    subprocess.run(['python3', '-B', str(BUILD), str(messages), str(work)], check=True,
                   capture_output=True)
    obj, = sorted(work.glob('locksbin.locks.locks.*cgu.00.rcgu.o.rcgu.o'))
    syms = subprocess.run(['nm', '-S', str(obj)], check=True, capture_output=True, text=True).stdout
    name, size = next((l.split()[3], int(l.split()[1], 16)) for l in syms.splitlines() if '7factory28_' in l)
    text = subprocess.run(['objdump', '-d', '-Mintel', '--no-show-raw-insn', '-j', '.text.' + name, str(obj)],
                          check=True, capture_output=True, text=True).stdout
    return size, norm(text)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('messages', type=Path)
    parser.add_argument('variants', nargs='+')
    opts = parser.parse_args()
    want = target()
    frame = next(l for l in want if l.startswith('sub    rsp'))
    print('target', hex(START), END - START, len(want), frame)
    original = SRC.read_text()
    a, b = original.index(MARK_A), original.index(MARK_B)
    try:
        for name in opts.variants:
            body, *helpers = name.split('+')
            s = original[:a] + (HERE / 'variants' / (body + '.rs')).read_text() + original[b:]
            for h in helpers:
                scope = dict(s=s)
                exec((HERE / 'variants' / (h + '.py')).read_text(), scope)
                s = scope['s']
            SRC.write_text(s)
            with tempfile.TemporaryDirectory() as tmp:
                size, got = rebuilt(opts.messages, Path(tmp) / 'x')
            lines = sum(1 for d in difflib.ndiff(want, got) if d[:1] in '+-')
            got_frame = next(l for l in got if l.startswith('sub    rsp'))
            print(name, size, len(got), got_frame, 'diff_lines', lines)
    finally:
        SRC.write_text(original)


if __name__ == '__main__':
    main()
