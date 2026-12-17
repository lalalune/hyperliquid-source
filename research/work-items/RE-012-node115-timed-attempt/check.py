"""Compare the #115 timed per-IP attempt 0x47849c0 with Profile::timed_acquire.

Run from the checkout root after building the constructor packet:

    bash research/work-items/RE-012-node115-ip-semaphore-constructor/build.sh DIR
    python3 research/work-items/RE-012-node115-timed-attempt/check.py DIR [--write]

Both bodies are disassembled with objdump. RIP displacements, direct branch
and call targets and symbol annotations are normalized; everything else,
including every stack offset and the instruction encoding choice for calls
(direct rel32 versus GOT-indirect), stays visible. The script prints both
sizes and the unified diff of the normalized streams. --write stores the
unrelocated rebuilt body as rebuilt.hex.
"""
import argparse
import difflib
import hashlib
import re
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x47849C0, 0x4784CF9
SYMBOL = '7Profile13timed_acquire'
CRATE = 'ip_semaphore_constructor'
LINE = re.compile(r'^\s*[0-9a-f]+:\t(.*)$')
BRANCH = re.compile(r'^((?:call|jmp|j[a-z]+)\s+)[0-9a-f]+$')


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def normalize(text):
    out = []
    for raw in text.splitlines():
        m = LINE.match(raw)
        if not m:
            continue
        ins = re.sub(r'\s*<[^>]*>', '', m.group(1))
        ins = re.sub(r'\s*\x23.*$', '', ins)
        ins = re.sub(r'\[rip\+0x[0-9a-f]+\]', '[rip+X]', ins)
        ins = BRANCH.sub(r'\1L', ins.strip())
        out.append(re.sub(r'\s+', ' ', ins))
    return out


def rebuilt(directory):
    deps = Path(directory) / 'release' / 'deps'
    for obj in sorted(deps.glob(CRATE + '-*.o')):
        for row in run('nm', '-S', str(obj)).splitlines():
            parts = row.split()
            if len(parts) == 4 and parts[2] in 'Tt' and SYMBOL in parts[3]:
                return obj, parts[3], int(parts[1], 16)
    raise SystemExit('timed_acquire not found under ' + str(deps))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('directory')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    digest = hashlib.sha256(NODE.read_bytes()).hexdigest()
    if digest != SHA256:
        raise SystemExit('unexpected node binary ' + digest)
    target = normalize(run('objdump', '-d', '-Mintel', '--no-show-raw-insn',
                           '--start-address=%#x' % START, '--stop-address=%#x' % END, str(NODE)))
    obj, name, size = rebuilt(args.directory)
    section = '.text.' + name
    source = normalize(run('objdump', '-d', '-Mintel', '--no-show-raw-insn', '-j', section, str(obj)))
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / 'body.bin'
        run('objcopy', '-O', 'binary', '--only-section=' + section, str(obj), str(out))
        body = out.read_bytes()
    assert len(body) == size, (len(body), size)
    diff = [d for d in difflib.unified_diff(target, source, 'node115', 'rebuild', n=0, lineterm='')
            if d[:1] in '+-' and d[:3] not in ('---', '+++')]
    print('target 0x%x..0x%x: %d bytes, %d instructions' % (START, END, END - START, len(target)))
    print('rebuild %s: %d bytes, %d instructions' % (name, size, len(source)))
    print('rebuild body sha256 (unrelocated) %s' % hashlib.sha256(body).hexdigest())
    print('normalized lines only in target: %d, only in rebuild: %d'
          % (sum(d[0] == '-' for d in diff), sum(d[0] == '+' for d in diff)))
    for d in diff:
        print('  ' + d)
    print('same extent: %s' % ('yes' if size == END - START else 'no'))
    if args.write:
        (HERE / 'rebuilt.hex').write_text(body.hex() + '\n')


if __name__ == '__main__':
    main()
