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
import importlib.util
import json
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / 'artifacts/node/115/hl-node'
SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x47849C0, 0x4784CF9
SYMBOL = '7Profile13timed_acquire'
CRATE = 'ip_semaphore_constructor'
# Every named call or GOT field of the rebuild must bind to this #115 target.
ANCHORS = {
    '8Timespec3now': 0x5c842e0,
    '8Timespec12sub_timespec': 0x5c84210,
    '3utc3Utc3now': 0x1629690,
    '9FlushGate4tick': 0x154ce40,
    '12ip_semaphore5prune': 0x476c260,
    '5entry': 0x476bf70,
    '14semaphore_slot': 0x476fb90,
    '9drop_slow': 0x5ce88c0,
    '13sample_one_in': 0x1562120,
    '9lock_slow': 0x5bb59d0,
    '11unlock_slow': 0x5bb5650,
    'drop_in_place$LT$$LP$core..result': 0x4783880,
    'drop_in_place$LT$core..result': 0x4783760,
    'panic_in_cleanup': 0x1680cab,
    '_Unwind_Resume': 0x63f0a50,
}
# Constant-pool fields: the #115 bytes at each target (u64-to-f64 halves,
# 1e9 and +inf), read and printed for the log; not part of the mask.
POOL = (0x451210, 0x450170, 0x458d50, 0x459010)
SPEC = importlib.util.spec_from_file_location(
    'ctor_check', HERE.parent / 'RE-012-node115-ip-semaphore-constructor' / 'check.py')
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


def relocated(directory):
    """Relocation-masked comparison through the constructor packet checker:
    the same object loading, GOT resolution and masking of four-byte
    relocation fields. Returns the record and the binding of every field."""
    base = importlib.util.module_from_spec(SPEC)
    SPEC.loader.exec_module(base)
    im = base.load_image()
    slots = base.dynamic(im)
    obj, name, sec, code = base.choose(base.load(Path(directory)), [SYMBOL])
    _, end = im.exact_fde(START)
    base.require(end == END, 'FDE end %x' % end)
    at = im.offset(START)
    body = im.blob[at:at + END - START]
    masks = [dict(offset=o, kind=k, addend=a) for o, k, a, _ in obj.rela(sec)]
    binds = base.bindings(im, slots, START, body, obj, sec)
    row = dict(start=START, end=END, purpose='timed per-IP attempt (Profile::timed_acquire)', credit=True,
               symbol=base.stable(name), source_offset=0, source_size=len(code), target_size=END - START,
               source_body_sha256=base.sha(code), target_body_sha256=base.sha(body), target=body.hex(),
               relocations=masks, bindings=binds, comparison=None)
    if len(code) == len(body):
        row['comparison'] = base.compare(code, body, masks)
    seen = {}
    for b in binds:
        for frag, addr in ANCHORS.items():
            if frag in b['symbol']:
                base.require(b['target'] == addr, 'anchor %s -> %r' % (frag, b['target']))
                seen[frag] = addr
    named = [b for b in binds if not b['symbol'].startswith('.')]
    base.require(all(any(f in b['symbol'] for f in ANCHORS) for b in named), 'unanchored named field')
    base.require(sorted({b['target'] for b in binds if b['symbol'].startswith('.')}) == sorted(POOL), 'pool')
    missing = sorted(set(ANCHORS) - set(seen))
    base.require(not missing, 'unbound anchors %s' % missing)
    pool = dict(('%#x' % a, im.blob[im.offset(a):im.offset(a) + 16].hex()) for a in POOL)
    return dict(target_sha256=base.SHA256, records=[row], pool=pool), code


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
    report, code = relocated(args.directory)
    assert code == body
    c = report['records'][0]['comparison']
    print('relocations masked: %d' % len(report['records'][0]['relocations']))
    for b in report['records'][0]['bindings']:
        print('  +%d kind %d %s -> %s' % (b['offset'], b['kind'], b['symbol'][:70],
                                         b['target'] if isinstance(b['target'], str) else hex(b['target'])))
    for a, data in report['pool'].items():
        print('  pool %s: %s' % (a, data))
    print('comparison: %s' % ('extent mismatch' if c is None else json.dumps(
        dict((k, v) for k, v in c.items() if not isinstance(v, list)), sort_keys=True)))
    if args.write:
        (HERE / 'rebuilt.hex').write_text(body.hex() + '\n', encoding="utf-8")
        (HERE / 'records.json').write_text(json.dumps(report, indent=1) + '\n', encoding="utf-8")


if __name__ == '__main__':
    main()
