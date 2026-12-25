"""RE-004 #3913. Interpret node #115's distribution and compare with the matching Rust source. Usage: replay.py EXAMPLE"""
import collections
import hashlib
import importlib.util
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
import fees_credit_distribution_115 as target  # noqa: E402

spec = importlib.util.spec_from_file_location(
    'earlier', ROOT / 'research/work-items/RE-004-fees-indexed-distribution/replay.py')
earlier = importlib.util.module_from_spec(spec)
spec.loader.exec_module(earlier)
ADD, SUB = '0:l1/src/qtys/mod.rs:835:1', '0:l1/src/qtys/impl_wei.rs:6:1'


def expected(image, patch=None):
    """Input rows, and the final words and overflow reports from the target's instructions."""
    img = target.Image(image, patch or {})
    insns = target.decode_all(img, target.Fdes(img))
    rows, out, groups = [], [], collections.Counter()
    for group, s, preload in earlier.vectors():
        if s['fn'] != 'dist':
            continue
        got = target.evaluate(img, insns, s)
        assert got['status'] == 'ok' and (patch or not got['bad']), (s, got['bad'])
        row, words, _ = earlier.case(s, preload, got)
        rows.append(row)
        out.append(words + ' | ' + ' '.join(SUB if h == target.LOC_SUB else ADD for h in got['hooks']))
        groups[group] += 1
    return rows, out, groups


def main():
    image = (ROOT / target.BINARY).read_bytes()
    print('node #115', target.check_digest(image))
    rows, want, groups = expected(image)
    run = subprocess.run([sys.argv[1]], input='\n'.join(rows) + '\n', text=True, capture_output=True, check=True)
    got = run.stdout.splitlines()
    assert len(got) == len(want)
    bad = [i for i, (a, b) in enumerate(zip(want, got)) if a.strip() != b.strip()]
    if bad:
        print(f'{len(bad)} of {len(want)} cases differ')
        return 1
    print('groups', dict(sorted(groups.items())))
    print(f'{len(want)} cases equal, {sum(w.count(":835:") for w in want)} addition and '
          f'{sum(w.count("impl_wei") for w in want)} subtraction reports in the same order')
    # The interpreter must be able to disagree: change the limit 1.01 in memory only.
    patch = {0x4590b8 + i: b for i, b in enumerate(struct.pack('<d', 1.02))}
    other = expected(image, patch)[1]
    diff = sum(a != b for a, b in zip(want, other, strict=True))
    assert diff
    print(f'limit 1.02 in the interpreter: {diff} cases differ')
    print('input', hashlib.sha256('\n'.join(rows).encode()).hexdigest())
    print('output', hashlib.sha256('\n'.join(want).encode()).hexdigest())
    return 0


if __name__ == '__main__':
    sys.exit(main())
