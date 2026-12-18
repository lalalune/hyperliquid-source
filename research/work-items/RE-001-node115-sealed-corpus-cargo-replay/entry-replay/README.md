# RE-001 #3929 · Restore the packed-time and wrapped-search comparisons

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `34a2c822faf4095c99f68369f7454be11e330e22`.
The [offline results](offline.log) preserve the three failures and new
comparisons. The Rust, captured ELF and sealed rows are unchanged.

## Why the comparisons stopped running

The packed-millis crate now imports lib.rs as `conversion` from
packed_millis.rs. Cargo reported the successful five-instance comparison
with that module prefix. The positive check still expected a root test.
The wrapped-search crate now contains a second pivot comparison and head
normalization in `probe_physical`. The mutation guard correctly rejected
both ambiguous edits before compilation. The sealed corpus calls `probe`.

Require the named comparisons to pass on the real sources and to fail
on the compiled controls. The wrapped edits use context unique to the
logical search. The one-occurrence guard remains and the physical path
is unchanged. All 22 crates and 38 mutations passed the debug replay.
The two named comparisons and their four mutations also ran in release.

## Target checks

The [time packet](../../RE-014-packed-millis-115/) binds five enclosing
FDEs and 219 selected instructions. Replaying its static evaluator gave
both frozen stream hashes over 30,220 evaluations. All 75 Rust smoke rows
occur in those streams, 15 per instance. Changing 719163 to 719162
increased the first raw result by 86,400,000 ms. Both clamped results
were zero. The raw comparison caught the change.

The [search packet](../../RE-001-wrapped-u64-search-115/) binds
`0x2ee0640..0x2ee0761` and `0x4551810..0x455192b`. Replaying the two
leaves reproduced both files byte for byte across 8,930 evaluations.
These are the first differing zero-based rows for each mutation.
The following row in each pair covers the other stride with the same result.

| Row | Capacity, head, keys, query | Target status, index | Mutation | Mutant status, index |
| --- | --- | --- | --- | --- |
| 50 | 1, 0, [0], 0 | 0, 0 | Strict midpoint comparison | 1, 0 |
| 320 | 2, 3, [0, 0], 0 | 0, 1 | Normalize one slot too far | 0, 0 |
| 910 | 3, 2, [0, 0, 0], 0 | 0, 1 | Skip equality at the wrap | 0, 2 |

## Offline reproduction

Run from the repository root. The Cargo test uses direct crate copies,
Rust 1.95.0 and the locked offline graph. The two native suites read the
authenticated ELF as data. They check the original corruptions separately.

```sh
python3 -B -m unittest discover -s tests -p test_sealed_corpus_crates_115.py -v
python3 -B -m unittest discover -s tests -p test_node115_packed_millis.py -v
python3 -B -m unittest discover -s tests -p test_wrapped_u64_search115.py -v
PYTHONPATH=research/work-items/RE-014-packed-millis-115 python3 -B -c 'import native; native.verify()'
PYTHONPATH=research/work-items/RE-001-wrapped-u64-search-115 python3 -B - <<'PY'
import hashlib, native
image = native.Image()
try:
    assert hashlib.sha256(image.data).hexdigest() == native.SHA
    rows, answers, seen = native.corpus(image)
    assert rows == (native.PACKET / "inputs.jsonl").read_bytes()
    assert answers == (native.PACKET / "expected.jsonl").read_bytes()
    assert len(seen) == 181
finally:
    image.close()
PY
```

For the focused release checks, apply each indicated replacement once to
lib.rs in a separate crate copy with the same research directory layout.
Build and test with `cargo +1.95.0 test --locked --offline --release`,
selecting `--lib` for time and `--test sealed_corpus` for search. Each
mutant must build before the named assertion fails with Cargo status 101.

The original raw-word and sorted ring premises still apply. No captured
program ran. This evidence adds no code-identity, caller or gate credit.
