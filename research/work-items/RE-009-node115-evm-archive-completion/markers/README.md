# RE-009 #3923 · Which archive members get a completion marker?

ABCI, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ac063e196bacd11cdf653d713d8370b97f2b0a59`. The [existing marker
loop](../../RE-009-node115-abci-execution-edges/README.md) also appears in
PR #11149. This check binds that loop to each arm of the
[existing completion decision](../../RE-009-node115-evm-archive-completion/README.md).
The new `DailyEvmArchiveCompletion::finish_with_markers` method takes
the selected directories and host operations as inputs and calls the
existing `mark_daily_evm_checkpoints` after the disposition step.

## Evidence

[Selected bytes and bindings](static.log) use linked ELF VAs. After tar
returns success at 0x38c4a3e, the archive code prepares the destination.
The final-file test at 0x38c4cdf and temporary test at 0x38c4d24 split
the following routes. All reach 0x38c4d68 assuming normal cleanup.

| Route | Control flow |
| --- | --- |
| Final regular | 0x38c4cfc calls 0x1502b80. That helper retests the temporary file at 0x1502ba8 before removal. The caller joins at 0x38c4d06 or drops the error and jumps at 0x38c4d12. |
| Temporary regular only | 0x38c4d55 calls 0x1502da0. A zero result jumps at 0x38c4d5e. Otherwise the first slot runs at 0x38c4d66 before falling through. |
| Neither regular | 0x38c4d2c jumps to the same loop without moving anything. |

The [selection](../../RE-001-node115-evm-archive-checkpoint-intersection/README.md)
from 0x38c4361 supplies a pointer array and count at stack +0x140 and
+0x148. R15 is count times eight, R14 is the array. From offset zero,
0x38c4d80..94 reads one pointer per eight bytes, calls 0x4468b70 and
loops in input order. The directory formatter 0x43cd590 reads +8/+16.
The second argument at 0x648b938 points to the twelve bytes at 0x7d2298.
The program at 0x43aa84 inserts a literal slash, preserving an existing
trailing slash. The marker operation at 0x4468bc9 resolves to 0x1505a50
with location `base/src/fu.rs` line 256 column 23. The nonzero return
goes through slot zero at 0x4468bda before the path buffer release.

[Check](check.py) binds eight RELATIVE slots and selected instructions.
For this ELF subtract 0x1000 for text offsets and 0x2000 for data.rel.ro.
Read rodata and .rela.dyn at their VAs. Six post-digest bit flips test
branch direction, stride, separator, basename and error cleanup.
[Offline tests](tests.log) cover ordinary operation failures, drop order,
duplicates, successful calls and an empty loop. All 139 component tests
that ran passed. One optional host LZ4 test was ignored.

## Reproduce

Run from the repository root with Python 3, GNU binutils and Rust 1.95.0.

```sh
set -eo pipefail
p=research/work-items/RE-009-node115-evm-archive-completion/markers
python3 -B "$p/check.py" | cmp - "$p/static.log"
python3 -OB "$p/check.py" | cmp - "$p/static.log"
(cd src/node115-abci && cargo +1.95.0 test --locked --offline --test evm_archive_markers)
(cd src/node115-abci && cargo +1.95.0 test --locked --offline --test integration daily_evm_archive_)
(cd src/node115-abci && cargo +1.95.0 test --locked --offline)
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The API starts after command success and classification. It assumes stable
file classifications and valid selected strings. The empty slice is a
loop boundary test. Native empty selections skip tar earlier. Metadata
races, filesystem helpers, nested panics and effects of actual marker
writes remain open. No captured execution, binary match or gate change.

### Integration on f2247832db

The [locked build](integration.log) stopped before compiling the target
test. The lockfile lacked both local dependencies declared by
node115-digest-vote-admission since a140cb27c8. Offline Cargo resolution
added the existing reference-handoff and support-gate edges. No package
versions changed. The same locked test then passed.
