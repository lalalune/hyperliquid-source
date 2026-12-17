# RE-002 #3929 • C++ personality coverage after sharding

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Replay inputs at `b378c1f232db618d50a289db987dc69acd992324`.

The inline reader missed all 4,677 starts after registry split
`7df172994096f32f14b0fb033baf71905e615456`. The existing fix
`6abe6d2d7243e2c0b980ae6a71598f34903873f1` loads the listed shards.
[Before](before.log) and [after](after.log) use the same live ELF test,
registry and static snapshot. Only the audit module changes for the negative
run. The checkout prefix was removed from the traceback.

The audit credits an FDE by start address. To check the full extents,
[the independent comparison](ranges.log) uses GNU readelf PC ranges for
CIE offset `0x730230` within `.eh_frame` (personality relocation at VA
`0x64fee68`). Half-open PC ranges are ELF VAs. The authenticated
`.text` section gives file offset = VA − `0x1000`.

| Native dependency shard | Exact FDE ranges | Raw equal bytes |
| --- | ---: | ---: |
| dep-native-libraries-01.json | 3,264 | 3,137,576 |
| dep-native-libraries-02.json | 1,413 | 771,094 |
| Total | 4,677 | 3,908,670 |

No inline hits, duplicate starts, unequal ends, masks or missing bodies.
These are existing dependency comparisons. This replay checks the stored
build slices, including three vendor census rows whose length comes from
the target interval. It does not rebuild them, establish function boundaries
or compare the source-side unwind metadata. The next check is whether the
source CIE encodings and LSDA references agree after linking. No gate change.

## Offline reproduction

Run from the repository root in Bash. The first block should exit 1 with
`4677 != 0`. Keep the shell variables for the subsequent passing blocks.
The host tool versions appear in ranges.log. No Cargo build is involved.

```bash
p=research/work-items/RE-002-i3929-release-relro-vtable-unwind-audit
t=test_audit_i8595_relro_vtable_unwind_115
w=work/i3929-replay
mkdir -p "$w"
old=90e1451b312a705f5922f0818c69cb7f6403483c
git show "$old:$p/relro_unwind_audit.py" > "$w/previous.py"
PYTHONPATH="tests:$w" python3 - "$t" <<'PY'
import importlib, previous, sys, unittest
test = importlib.import_module(sys.argv[1])
test.audit = previous
case = test.TestAuditI8595RelroVtableUnwind115('test_live_static_elf_matches_committed_ground_truth')
result = unittest.TextTestRunner(verbosity=2).run(case)
sys.exit(not result.wasSuccessful())
PY
```

```bash
python3 "tests/$t.py" -v
python3 "$p/relro_unwind_audit.py" --self-test
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

```bash
set -eo pipefail
elf=artifacts/node/115/hl-node
sha256sum "$elf"
python3 -V
cargo +stable --version
rustc +stable --version
readelf --version | sed -n '1p'
readelf -WS "$elf" | grep -E ' \.text | \.eh_frame '
readelf -Wr "$elf" | grep __gxx_personality
readelf -W --debug-dump=frames "$elf" | grep -E 'cie=00730230 ' > "$w/frames"
head -1 "$w/frames"
tail -1 "$w/frames"
python3 - "$w/frames" <<'PY'
from collections import Counter
from hashlib import sha256
from pathlib import Path
import json, sys

index = json.loads(Path('research/byte-windows.json').read_bytes())
node = index['targets']['node115']
elf = Path(node['path']).read_bytes()
assert sha256(elf).hexdigest() == node['sha256'] == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
lines = Path(sys.argv[1]).read_text().splitlines()
ranges = dict(tuple(int(v, 16) for v in line.split('pc=')[1].split('..')) for line in lines)
assert len(ranges) == len(lines) == 4677
seen, sources, totals = set(), {}, Counter()
print('inline rows', len(index['windows']), 'listed shards', len(index['shards']))
for name in ['inline', *index['shards']]:
    rows = (index if name == 'inline' else json.loads(Path(name).read_bytes()))['windows']
    count = size = 0
    for row in rows:
        a, b = row['start'], row['end']
        if row['target'] != 'node115' or a not in ranges:
            continue
        assert a not in seen and b == ranges[a] and row['dependency'] == 'native-libraries'
        assert 0x1419300 <= a < b <= 0x1419300 + 0x4fd7700
        body = elf[a-0x1000:b-0x1000]
        src = row['source']
        path, off = src['path'], src['offset']
        assert src['encoding'] == 'binary' and src.get('length', b-a) == b-a
        if path not in sources:
            sources[path] = Path(path).read_bytes()
        assert sources[path][off:off+b-a] == body
        assert sha256(body).hexdigest() == row['target_body_sha256'] == src['body_sha256']
        totals[path] += 1
        seen.add(a)
        count += 1
        size += b-a
    if count or name == 'inline':
        print(name, 'exact ranges', count, 'raw equal bytes', size)
assert seen == ranges.keys()
for path, n in sorted(totals.items()):
    print(n, path)
print('raw equal', len(seen), 'bytes', sum(b-a for a,b in ranges.items()), 'missing', len(ranges.keys()-seen))
PY
```
