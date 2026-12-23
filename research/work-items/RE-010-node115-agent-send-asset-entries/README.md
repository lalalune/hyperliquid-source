# RE-010 · AgentSendAsset entries for arm 81

Action dispatch and handlers, #3924. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis on `3f6a6771aca1cf33438d15bd37043335fc4910fa`.

How do the entries behave when one or both indexed lookups miss, and
who releases a parsed request on an owner mismatch? These are the callees
of the [central wrapper](../RE-010-node115-send-asset-wrappers/) and
its two siblings. The [earlier transfer model](../RE-010-node115-transfer-handlers/)
identified the indexed owners. This packet reconstructs all three full
entry functions and interprets the lookup and rejection paths.

| Copy | Direct call | Wrapper call | Entry, exclusive end | Raw agreement | Outside relocations |
|---|---|---|---|---|---|
| Central | 0x2bdc02e | 0x2c101e1 | 0x2c33240..0x2c3368e | 1058/1102 | 1054/1054 |
| Timed | 0x55f9f2a | 0x5516e91 | 0x5576c90..0x55770de | 1064/1102 | 1054/1054 |
| Recording | 0x55faffa | 0x551b921 | 0x5576840..0x5576c8e | 1064/1102 | 1054/1054 |

## Node observations and interpretation

Offsets below are relative to each entry. The input request is the fourth
argument. Six string header addresses, 24 bytes apart, go to the parser
at +0x7c. A parser error copies all 112 error bytes. On success the
entry takes a 184-byte value. The test at +0x163 selects between its
optional source and the original caller. The second lookup uses the
destination at value +136. Each queries the same index at state +0x3ca0
(+0x4810 in recording). Empty and singleton indices bypass hashing.
For larger indices the two calls to 0x4717440 feed 0x3ed25b0. A row
is 48 bytes, with the lookup key at +8 and replacement at +28.

Each missing row preserves its own input. There is no follow-up lookup
of a replacement. For example, a destination pointing to a third key
which points to the caller still fails if the caller has no row. Equal
replacements pass. The entry compares all 20 bytes, including the final
four. Success forwards the original caller and the unmodified value
with the option tag 1 and request +0x90 as nonce.

On a mismatch +0x37c writes 0x199. A nonzero word at value +48 triggers
the indirect call at +0x3a6 through table +32 with storage at value +72
and the words at +56 and +64. Cleanup also appears on the unwind path.
The optional guard in [types.rs](types.rs) models the observed ownership
and offsets. Its concrete type and the cleanup implementation are unknown.

## Comparison and controls

[agent.rs](agent.rs) uses the existing MIT [map and state declarations](../RE-010-node115-sub-spot-processors/transfer.rs)
and the [request builder](../RE-010-node115-request-builders/) layout.
[census.py](census.py) compiles two independent runs of each configuration
with rustc 1.95.0, edition 2021, optimized, checked overflow, thin LTO and
IndexMap 2.10.0 from the existing locked harness. The comparison uses
four codegen units. The emitted destination fallback copies its last
four bytes first at +0x24d, then the first 16 at +0x258. A single Rust
copy reverses those instruction pairs and leaves 24 differing bytes.
With 16 codegen units the first hash field moves from +0x1df to +0x1db.
These experiments establish a reproducing source shape. The original
source idiom and compiler configuration are unknown.

[bodies.bin](bodies.bin) stores unedited emitted text. Central and timed
share offset zero. Recording starts at 1102. [census.json](census.json)
retains the raw streams, differences, failing controls, frame records
and operand bindings. Per body only the four-byte displacements of
seven PLT32 calls, four GOTPCREL references and one PC32 location are
masked. The checker validates instruction positions, target addresses,
symbol roles, addends, imports, panic slots and IndexMap source location.
The CIE, call frame program and LSDA agree under the repository unwind
comparator. The evidence covers these three FDEs. Equality of parser,
submit, hash, lookup and allocator implementations, whole executable
layout and end-to-end execution remain outside this comparison.

## Evidence

Change types: non-ui

Test results: [Module checks](tests.log) and [two independent Rust layout tests](offline.log). Python 3.14.10, Capstone 5.0.7, pyelftools 0.33 and Rust 1.95.0. The initial locked module test stopped before compilation because the base lockfile omitted the existing local number identifier dependency of the enum matchers. Offline Cargo metadata supplied the missing dependency. The resulting lockfile equals upstream commit 979e54f1087. No dependency changes are included here.

Proof of change: [Comparison](offline.log) rejects each of 3,306 single-byte corruptions and nine CIE, CFA and LSDA corruptions. [Replay](replay.py) uses the pinned ELF as data. It interprets both entries into the index per request, including hash and lookup helpers, and models parse, submit, memcpy and cleanup at their call boundaries. Each copy covers 224 owner combinations with and without cleanup and with two submit results, plus three parser failures. Nine branch inversions exercise source selection, owner equality and cleanup. Unwind metadata is compared statically.

Runtime logs: [Offline target replay](replay.log), [compiled comparisons](offline.log) and [module tests](tests.log). The [integrated test](../../../src/action-dispatch/tests/transfers.rs) checks all 224 [owner decisions](owners.tsv) using synthetic keys. [cases.rs](cases.rs) also checks release and submit counts. No captured process, user data or network actions were used.

From the repository root with the pinned image and cached dependencies

```sh
p=research/work-items/RE-010-node115-agent-send-asset-entries
python3 -B "$p/replay.py" | diff - "$p/replay.log"
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
m=src/action-dispatch/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path "$m"
cargo +1.95.0 test --offline --locked --manifest-path "$m" --release
cargo +1.95.0 clippy --offline --locked --manifest-path "$m" --all-targets --no-deps -- -D warnings
make fde-index
python3 -B -m unittest -v tests.test_action_entry_inventory_115 tests.test_action_dispatch_closure_115
python3 -B research/work-items/RE-010-node115-action-entry-inventory/inventory.py --registry
```

Regeneration uses `replay.py --write` followed by `census.py --write`,
`python3 -B tools/register_census_delta.py "$p"` and `make catalogue`.
The remaining expanded handler and caller inventory stays open.

The registry counts these three functions through
[the dispatch packet](../RE-010-node115-dispatch-agent-send-asset/README.md),
which has the same compiler bodies. This packet adds no byte credit of its own.
