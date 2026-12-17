# RE-009 · EVM checkpoint publication

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with local storage
work. The probe runs synthetic filesystem operations on independent
Rust code. No captured executable, generated command or shell plan runs.

## Evidence from the writer

The height path calls 0x15024a0 at 0x422f532. Empty marker creation
reaches the same function at 0x1505b37. The writer requests a string at
0x15024cf and places it under fu_write_string_to_file_tmp/ before calling
0x1502f90. The preferred form uses the configured home and tmp. The name
producer joins two values with an underscore and replaces spaces with
underscores. Its exact time and randomness sources remain outside the
probe. See the [parent fallback trace](../RE-009-node115-restore-directory-copy/README.md)
and [earlier branch evaluation](../RE-009-atomic-write-115/README.md).

The temporary write at 0x150255d precedes the writer's own destination
parent check. On error the call at 0x1502575 formats both paths and
the I/O error, then exits through 0x1502651. The directory failure also
bypasses the move. On success 0x150264b dispatches through 0x64e0a00.
The savep callers additionally check the parent before calling this
writer. The isolated fixture exercises the writer's own ordering.

## Newly matched bodies

| Entry | Bytes | Equal raw | Interpretation |
| --- | ---: | ---: | --- |
| 0x15026e0 | 132 | 103 | Construct the write failure and drop the I/O error |
| 0x1502da0 | 482 | 422 | Check the source and prepare a move through the shared runner |

The move uses a metadata existence test. Missing source reports a
bounded message beginning with mv and the source. The formatter at
0x14ce760 sets the 10,000-byte budget and refers to the five-byte suffix
[...]. For an existing source, 0x1502e49 calls the word renderer shared
with directory copy. The inputs are mv, source and destination. The
tag at +24 is zero at 0x1502e81, selecting output discard at the
runner. The fixture records this plan at the dispatch boundary.
It checks quoting of spaces and an apostrophe, omitted whitespace-only
destination, a NUL error, an overlong UTF-8 path, write failure before
parent creation, a failed parent after successful temporary write,
binary bytes and truncation to an empty marker. Synthetic values stand
in for the name inputs and configuration.

## Restore integration

The database crate's restore_evm_checkpoint_with_publication takes a
configured home, a supplier of generated basenames and an argument-vector
runner. See [the name producer](../RE-001-node115-foundation-registration-retry/README.md)
for the separate timestamp and random word reconstruction. The adapter
rejects empty names, dot components and path separators. This input check
is local to the adapter. The existing fixture entry point without home
configuration keeps its sibling temporary file.

Marker and height publication check the parent, stage the bytes, recheck
the parent and probe the source before requesting mv. If the first
temporary directory cannot be prepared, the fallback prefixes the
complete original path with /tmp/. Two failed preparations leave the
original name selected. The path unit test records the three outcomes
without writing to the fallback directory.

restore-validation.txt covers both database build profiles. Synthetic
trees use a local cp and simulate the mv callback with rename or a
permission failure. The tests check the empty marker, LtHashes copy
before height publication, replacement with u64::MAX in decimal,
temporary bytes left after a failed move and a failed write without
a move in zero mode. Marker and height failures are returned for
inspection while restore continues, reflecting the ignored results at
the caller. This tests local ordering. Shell rendering, error text and
external process behavior remain separate.

## Reproduce

Run from the repository root with the locked crates cached.

```
bash research/work-items/RE-009-node115-checkpoint-publication/check.sh
```

validation.txt records two offline runs. The verifier compares whole
FDEs to saved compiler function bodies and checks linked symbol sizes.
Only 25 four-byte compiler relocation fields are masked. Each must
address the corresponding code, import, slot or literal. All 614
single-byte changes are rejected. records.json retains the raw
comparisons, including differing bodies for the writer (580 vs 561),
renderer (428 vs 469), fixture runner (550 vs 1,614) and I/O error
drop (173 vs 209). Identical duplicate symbol definitions must agree
on code and relocations to be reused. The formatter probe uses the
internal interface of the pinned anyhow release.

Both new windows are shared filesystem operations attributed here to
their checkpoint callers. Exclusive ownership, full writer identity,
shell behavior, cross-device moves, durability, unwind tables and
component equivalence are unresolved.
