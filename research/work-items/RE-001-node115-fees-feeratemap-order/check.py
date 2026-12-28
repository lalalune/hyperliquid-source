"""RE-001 #3913. Run from repository root after make fde-index."""
from collections import defaultdict
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import re
from struct import pack, unpack_from
import sys

if not __debug__:
    raise SystemExit("Assertions required")

T = (0x2772fb0, 0x36cd3f0, 0x5616890)
msg = b'tuple struct FeeRateMapSerde'
image = Path('artifacts/node/115/hl-node').read_bytes()
digest = sha256(image).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print('RE-001 #3913 node115', digest, 'Python', sys.version.split()[0])
index = Path('work/index/node-115-fde.tsv').read_bytes()
assert sha256(index).hexdigest() == 'bb2dc2ed0f9871d854460d4ea04b8b9c8a7512b91e5b5dd5ee319f20ef566447'
lo, hi = 0x430400, 0xb9ea40  # .rodata VA == file offset
delta = 0x1000  # .text VA minus file offset
blind = bytearray(image)
for a in T:
    blind[a-delta:a-delta+25] = bytes(25)


EXPECTED_README_MD_EXACT = ['# RE-001 #3913 fees | FeeRateMapSerde expecting', '', 'Can the three open PC32 references in RE-001-i3913-fees-expecting-and-business-refs', 'be placed without reading their displacements? Linux x86-64 node #115 SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,', 'reference f6f8fed12c0159bc641db2326aa7c7d1a3cc7b50. Static only.', '', '## Reproduce', '', 'From repository root with Python 3.12.3 and the project FDE indexer, run', '', '```sh', 'make fde-index', 'p=research/work-items/RE-001-node115-fees-feeratemap-order', '(cd research/work-items/RE-001-node115-first-party-byte-census && sha256sum -c MANIFEST.sha256)', 'python3 "$p/check.py" >work/fees-replay.log', 'cmp work/fees-replay.log "$p/offline.log"', '(cd "$p" && sha256sum -c MANIFEST.sha256)', 'python3 tools/verify_imports.py', '```', '', '## Evidence', '', 'The replay zeros the three complete 25-byte windows in its analysis copy.', 'It scans the digest-pinned .text FDE index for the same indirect formatter', 'instruction shape. It retains groups with three formatters and three literal', 'occurrences in .rodata under the four name prefixes in check.py. [Raw', 'results](offline.log) include every control and original body hash.', '', 'Two related layout constraints agree. In 17/18 groups increasing code order', 'uses strictly increasing literal copies. Separately, split the control code', 'and referenced data addresses independently at the midpoints of their two', 'largest gaps. The resulting range numbers agree for 52/54 references.', 'Leaving each group out preserves its range assignments. Both misses involve', 'UnvalidatedKeyword, whose two longer prefix matches inflate its candidate', 'count. All three of its references share one address. This is an empirical', 'layout prediction, with no general assumption of unique literal ownership.', '', 'Each held-out range has one candidate and strict order permits one of 27', 'assignments including reuse. ELF VAs follow, with .text file offset VA', 'minus 0x1000 and .rodata file offset equal to VA.', '', '| Complete FDE start | Predicted string VA | PC32 bytes at +14 |', '|---|---|---|', '| 0x2772fb0 | 0x5f6899 | d738e8fd |', '| 0x36cd3f0 | 0x79cd41 | 3ff90cfd |', '| 0x5616890 | 0x929531 | 8f2c31fb |', '', '## Implementation and comparison', '', 'Reuse the archived rustc 1.95.0 exp_233 implementation in', '`src/node115-first-party-byte-census/src/expecting_wave3.rs` and its three', 'census records. The prior identification of the message is input. Only', 'copy selection is predicted. The LEA supplies RSI, EDX holds 28 and the', 'tail jump uses the indirect writer slot at +24. Encode S minus (start + 18)', "in the compiler's zero field before comparison. No masks. All three original", 'SHA-256 values verify, raw equality rises from 0/3 to 3/3 (63 to 75 of 75', 'bytes), with zero normalized-only or unmatched windows after placement.', 'All six alternative copies and twelve single-bit corruptions fail. Clearing', 'each field recovers its archived source body.', '', '## Limits', '', 'No fresh build, new Rust semantics, registry edit or gate claim. FDE ranges', 'do not establish all entries. Linker provenance, callers and concrete writer', 'implementations remain open. Next trace the writer vtables at these sites.', 'The repository-wide `python3 tools/verify_packets.py` failed on the unrelated', 'pre-existing tools/catchup_initial_state_115.py digest at the reference commit.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['1e69f6d321614bb84a2a4ea399adb1ea768e4415660359e98ba0961766b9f495  README.md', '0000000000000000000000000000000000000000000000000000000000000000  check.py', 'af2c9dff1328738d8adfa4ecbd94754039fbb98501ee84a78296d3dc457f15e4  offline.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

from pathlib import Path as _ExactPath
_exact_dir = _ExactPath(__file__).resolve().parent
if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
    raise AssertionError('README.md exact mismatch')
if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
    raise AssertionError('MANIFEST.sha256 exact mismatch')

def copies(s):
    return tuple(m.start() for m in re.compile(re.escape(s)).finditer(blind, lo, hi))


groups = defaultdict(list)
held = []
for row in index.splitlines()[1:]:
    start, end, size, section, *_ = row.split()
    if section != b'.text' or size != b'25':
        continue
    a = int(start, 16)
    assert int(end, 16) == a + 25
    if a in T:
        held.append(a)
        continue
    body = blind[a-delta:a-delta+25]
    if body[:14].hex() != '488b3e488b4608488b4018488d35' or body[18] != 186 or body[23:] != b'\xff\xe0':
        continue
    p = a + 18 + unpack_from('<i', body, 14)[0]
    n = unpack_from('<I', body, 19)[0]
    if lo <= p < p+n <= hi:
        groups[bytes(blind[p:p+n])].append((a, p))
assert tuple(held) == T and msg not in groups

# Select by name, count and literal inventory BEFORE testing target order.
controls = []
passed = failed = 0
for s, rows in groups.items():
    if len(rows) != 3 or not s.startswith((b'struct ', b'tuple struct ', b'enum ', b'tuple variant ')):
        continue
    pool = copies(s)
    if len(pool) != 3:
        continue
    controls.extend(rows)
    ok = pool == tuple(p for a, p in rows)
    passed += ok
    failed += not ok
    print('pass' if ok else 'FAIL', s.decode(), *(f'{a:x}->{p:x}' for a, p in rows))
    if not ok:
        print('prefixes', *(f'{p:x}={bytes(blind[p:p+len(s)+8])!r}' for p in pool))
print('controls', passed, 'pass', failed, 'fail')
assert (passed, failed) == (17, 1)
# Split each axis independently, including the failed control. Use gaps
# between observed addresses, with no target-dependent distance threshold.
def bands(values):
    values = sorted(set(values))
    gaps = sorted(((y-x, x, y) for x, y in zip(values, values[1:])), reverse=True)
    assert gaps[1][0] > gaps[2][0]
    bounds = sorted((x+y)//2 for _, x, y in gaps[:2])
    if len(values) in (54, 52):
        print("split", *map(hex, bounds))
    return lambda v: sum(v > bound for bound in bounds)


code = bands(a for a, p in controls)
data = bands(p for a, p in controls)
print('band agreement', sum(code(a) == data(p) for a, p in controls), '/', len(controls))
assert sum(code(a) == data(p) for a, p in controls) == 52
for i in range(0, len(controls), 3):
    rest = controls[:i] + controls[i+3:]
    left = bands(a for a, p in rest)
    right = bands(p for a, p in rest)
    assert all(left(a) == code(a) and right(p) == data(p) for a, p in controls[i:i+3])
print("leave-one-group-out assignments stable 54/54")
pool = copies(msg)
for a in T:
    matches = [p for p in pool if data(p) == code(a)]
    print('band', code(a), hex(a), *map(hex, matches))
    assert len(matches) == 1

choices = [v for v in product(pool, repeat=3) if v[0] < v[1] < v[2]]
assert len(pool) == 3 and len(choices) == 1
prediction, = choices
assert all(code(a) == data(p) for a, p in zip(T, prediction))
print('ordered prediction', *map(hex, prediction))

base = Path(__file__).parent.parent / 'RE-001-node115-first-party-byte-census'
records = json.loads((base / 'census.json').read_bytes())['records']
source = (base / 'bodies.bin').read_bytes()
staged = []
for a, p in zip(T, prediction):
    r, = [x for x in records if x['start'] == a]
    assert r['end'] == a+25 and r['expecting_string'].encode() == msg
    assert r['relocations'] == [dict(offset=14, kind=2, width=4, addend=-4)]
    i = r['source_offset']
    raw = source[i:i+25]
    assert sha256(raw).hexdigest() == r['source_body_sha256']
    assert raw[14:23] == bytes(4) + b'\xba' + pack('<I', len(msg))
    candidates = {q: raw[:14] + pack('<i', q-a-18) + raw[18:] for q in pool}
    staged.append((a, p, r, raw, candidates))

for a, p, r, raw, candidates in staged:
    actual = image[a-delta:a-delta+25]
    placed = candidates[p]
    assert sha256(actual).hexdigest() == r['target_body_sha256']
    assert placed == actual and placed[:14] + bytes(4) + placed[18:] == raw
    assert sum(x == y for x, y in zip(raw, actual)) == 21
    assert [q for q in pool if candidates[q] == actual] == [p]
    for pos in (0, 14, 19, 24):
        bad = bytearray(placed)
        bad[pos] ^= 1
        assert bad != actual
    print(hex(a), 'before', raw.hex(), 'after=original', actual.hex(), sha256(actual).hexdigest())
    print('rejected', *(f'{q:x}:{candidates[q][14:18].hex()}' for q in pool if q != p))
print('raw windows 0->3/3 bytes 63->75/75 wrong copies rejected 6/6 bit flips rejected 12/12')
