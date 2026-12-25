# RE-009 #3910 · Preserve the cause chain in the archive reader

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison and synthetic offline Rust tests. This fixes the internal
diagnostic. There is no change to the RPC response policy.

## Which formatter does the worker use?

The earlier and corrected Rust [reader models](../RE-009-i3910-db-markers/readers.rs)
both produce the same unlinked 297 bytes at 0x16940b0. The [compiler
records](../RE-009-i3910-db-markers/objects.json) distinguish the two
through a PC32 reference at +0x96. Case 2 in the five-entry switch at
0x47b390 enters at +0x87. The instruction at 0x1694143 loads the address
of the 12-byte callback at 0x1695cd0, which dereferences twice. The earlier
Display callback is nine bytes long and dereferences once. The Debug model
also agrees with the [independent sysroot body](../RE-009-i3910-storage-residual-rebuilds/)
at offset 0.

[Replay](replay.py) clears the calling reader and all other DB marker code
windows, the callback, the switch and eight unwind ranges before placement.
The registered formatter at 0x1457040 uses the unique GOT slot 0x64dfc18
for the separately identified anyhow 1.0.86 ErrorImpl::debug at 0x14566a0.
Place the compiler GOTPCREL using that slot, addend −4 and field address
0x1695cd8. Then open the held-out caller to check both PC32 edges. This is a
prediction for a known entry, independent of its own operand. The identification
of the disjoint anchors is an input. See [the role evidence](../RE-009-i3910-db-markers/).
The callback now compares with all 12 bytes retained. The old four-byte
mask and candidate are preserved in the registry history.

Five compiler FDEs (268 bytes) and three LSDAs (116 bytes) agree. The
unwind index supplies record positions. A separate FDE selects each CIE
class. For tables, the adjacent FDE's table start minus compiler table
length supplies the address. This assumes adjacency, checked on the target.
Only the last four zero CFA padding bytes of the 0x1696db0 object FDE are
trimmed. [Records](records.json) list each interval. No shared CIE, switch
or second copy of an existing text range counts as new coverage. The
[offline run](offline.log) rejects a shifted callback, a different GOT slot,
the shorter Display adapter and individual mutations of all 396 bytes.

## Behavior and reproduction

With error context `archive worker failed` and cause `stopped on row 23`,
[the previous implementation](before.log) drops the cause. The corrected
[async reader](../../../src/node115-db/archive-block/async_reader.rs)
uses Debug for Join alone. [Both regressions pass](after.log), including
all four other tag conversions. [All 28 archive tests](all.log) pass.
Those three logs retain the test output after the compiler messages.
[The integrated run](../RE-009-i3910-native-receipt/stream.log)
rechecks the tests with the current lockfile and source hashes.

```sh
p=research/work-items/RE-009-i3910-reader-join
mkdir -p work
python3 -B "$p/replay.py" > work/reader-join.log
cmp "$p/offline.log" work/reader-join.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-db/archive-block/Cargo.toml --features async-reader --test reader_error
cargo test --offline --locked --manifest-path src/node115-db/archive-block/Cargo.toml --features async-reader,archive-index -- --test-threads=1
```

Use Python 3.12, pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0 and
[the object rebuild](../RE-009-i3910-db-markers/README.md) on Linux x86-64.
The [original archive probe](../RE-009-node115-archive-joins/) had included
the production module directly. It now has the earlier input with digest
`4532c2a101ec969423b719f1b13bea77cfd0a69db1edde692200561c0e493da7`
beside it. The point-version, task and cancellation builds must stage the
same fixture. Using live paths either broke the input pin or omitted the
module, so those replays have been adjusted to keep the original evidence.

[Paired rebuilds](legacy-replay.log) agree on all 53 accepted sections
(11,795 bytes) and the existing comparison rules. The historical strict
comparison to the original export fails in both builds for two TLS offsets
in the previously rejected 339-byte excerpt for 0x2e4b3d0 and 93 symbol
spellings in the value report. The task report agrees exactly. These are
retained differences. No new match for the rejected section is claimed.
