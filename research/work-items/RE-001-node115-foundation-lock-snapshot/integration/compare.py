"""RE-001 #3906. Replay five pinned compiler comparisons in the probe tree."""
from hashlib import sha256
import json
from pathlib import Path
import runpy

PACKETS = Path('research/work-items')
FAMILY = 'RE-001-node115-foundation-lock-'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(path):
    return sha256(path.read_bytes()).hexdigest()


def negative(compare, original, changed):
    try:
        compare(original, changed)
    except ValueError:
        return
    raise ValueError('accepted a change to the report')


def main():
    check(sha(Path('artifacts/node/115/hl-node')) == TARGET, 'target')
    check(sha(Path('src/node115-base/src/lock_id.rs')) ==
          '6e2cf7da46e13ac5700493f5d70037e11bc9c9c52d7f63726009e2cce097ad52', 'probe source')
    helper = PACKETS / 'RE-002-node115-json-expected-literals-link/promotions.py'
    check(sha(helper) == '565741021230ffd22c5941bd2e35abf039037c900438c5608d1ec1302f7db53e',
          'ThinLTO comparison')
    promotions = runpy.run_path(str(helper))
    compare = promotions['check_report']
    print('Linux node #115', TARGET)
    seen = set()
    for name, count in [('snapshot', 35), ('results', 6), ('owned', 16),
                        ('shared', 14), ('info', 2)]:
        print(name, flush=True)
        here = PACKETS / (FAMILY + name)
        for line in (here / 'MANIFEST.sha256').read_text(encoding="utf-8").splitlines():
            wanted, key = line.split('  ')
            check(sha(here / key) == wanted, key)
        verifier = runpy.run_path(str(here / 'verify.py'))
        doc, code = verifier['verify'](verifier['load_image'](), Path('work') / name)
        original = (here / 'records.json').read_bytes()
        rebuilt = (json.dumps(doc, indent=2) + '\n').encode()
        check((code.hex() + '\n').encode() == (here / 'rebuilt.hex').read_bytes(), 'compiler bytes')
        check(doc['target_sha256'] == TARGET, name)
        compare(original, rebuilt)
        print('Report bytes equal before checking private symbol IDs', original == rebuilt)
        print('Original and replay SHA-256', sha256(original).hexdigest(), sha256(rebuilt).hexdigest())
        rows = doc['records']
        check(len(rows) == count and all(r['comparison']['relocation_qualified'] for r in rows),
              'qualified rows')
        for r in rows:
            check(r['start'] not in seen, 'duplicate body')
            seen.add(r['start'])
        print('Compared', len(rows), 'raw', sum(r['comparison']['raw_equal_bytes'] for r in rows),
              'bytes', sum(r['comparison']['bytes'] for r in rows))
        match = promotions['PROMOTED'].search(rebuilt)
        check(match, 'missing promoted symbol')
        # Corrupt only the Rust hash, force an out-of-range ID, break a repeated
        # identity and change a target byte. All must fail, even if IDs changed.
        start, end = match.span(2)
        pos = start - len(b'E.llvm.') - 1
        changed = rebuilt[:pos] + (b'0' if rebuilt[pos] != 48 else b'1') + rebuilt[pos+1:]
        negative(compare, original, changed)
        negative(compare, original, rebuilt[:start] + b'18446744073709551616' + rebuilt[end:])
        repeated = next(m for m in promotions['PROMOTED'].finditer(rebuilt)
                        if rebuilt.count(m[0]) > 1)
        check(b'.llvm.1"' not in rebuilt, 'unexpected ID collision')
        negative(compare, original, rebuilt[:repeated.start(2)] + b'1' + rebuilt[repeated.end(2):])
        negative(compare, original, rebuilt.replace(TARGET.encode(), b'0' * 64, 1))
        print('Rejected four mutations')


if __name__ == '__main__':
    main()
