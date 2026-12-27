# RE-011 #3918 · node #115 storage loader and database adapter

- Component `evm`. The outer function belongs to the `vendored-crates` dependency. It
  instantiates revm with an independently written database and inlines the account and
  slot reads. This packet proposes one dependency window and zero first-party windows.
- Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
  Repository base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
- The complete `.text` FDE `[0x433bcf0, 0x433c5c9)` contains 2,265 bytes. All
  addresses are linked ELF VAs with exclusive ends. Bytes, FDEs, calls and test results
  are observations. Source identity, field names and private error variants are inferences.
- Static target analysis only. No node, network, DB files, keys or chain actions. The
  executable test harness runs new Rust against synthetic in-memory state.

## What changed in the reconstruction

The database adapter in `src/evm/src/db_adapter.rs` checks account presence before it
reads a slot. In the node, `0x433bfad` checks a dword at account+0x78. Both branches call
`0x3d48970` on state+0x20, at `0x433bfd7` and `0x433c075`. Only a present account
leads to `0x433c105`, the call to `0x3d48700` on state+0x1230. The slot reader receives
four native limbs followed by the address. Missing records and normal returns from
reader error cleanup yield zero. The model for this dword is an optional account ID.
The published default `storage_by_account_id` delegates to `storage`. A newly
created account bypasses both reads. The existing
[standalone readers](../RE-011-node115-evm-queries-and-readers/README.md) independently
show the same account presence rule. The low-level `storage_peek` still exposes raw
records. The new test creates an orphan slot, checks both the journal and the database,
then adds a present empty account and checks that the slot becomes visible.

The builder at `0x3d47d20` emits a 52-byte suffix containing the 20-byte address and
native slot limbs 3, 2, 1 and 0, each byte-swapped. The caller of
`EvmStateAdapter::encode_storage_db_key` in `src/evm/src/fork_state.rs` supplies a
big-endian byte array. The previous extra reversal of the four eight-byte groups
moved bit zero into the first group. The fix copies those 32 bytes directly.
The 258 [key vectors](../RE-011-storage-read-115/key-vectors.tsv) cover every single-bit
slot, zero and the maximum. The existing adapter chooses `Es` as the prefix. The
[storage-read evidence](../RE-011-storage-read-115/README.md) supplies the suffix
and treats the runtime prefix as a parameter.

## Byte and reference comparison

[load.rs](load.rs) instantiates the unmodified `revm-context-interface 41.0.0`
`JournaledAccount::sload_concrete_error` in `src/journaled_state/account.rs` with
an infallible database. It uses the existing MIT [engine layout](../RE-011-node115-evm-queries-and-readers/engine.rs).
`basic`, `code_by_hash` and `block_hash` are declarations at the boundary of this
probe. The extra exports exercise common generic instantiations for warm keys, access
lists and account maps. They affect codegen partitioning. The driver retains the
loader and does not call the extra exports.

| Build | Body bytes | Raw equal to #115 | Comparison |
|---|---:|---:|---|
| Without the access-list and account-map exports | 2,263 | 1,983 at shared offsets | Different branch direction and placement of the journal growth block, rejected |
| First and second ThinLTO objects | 2,265 each | 2,223 each | Identical object hashes, 2,221 of 2,221 outside RELA |
| Linked Rust runner | 2,265 | Separate placement | Same 2,221 bytes, every reference resolves to its own Rust symbol |

[compare.py](compare.py) checks the digest, parses the FDE and a complete compiler
`STT_FUNC`, and compares [bodies.bin](bodies.bin), the unlinked bytes. It accepts only
the 11 actual four-byte object relocations with addend −4 and zero object fields.
This excludes 44 bytes, two of which also agree raw. Each operand must end at the
instruction boundary. No target displacement is copied into the source. Eight
mutations exercise body, extent, reference destination and relocation checks.
[records.json](records.json) includes both object hashes, exact fields, destinations,
the target file offset and the nine `ff 15` call sites through GOT `0x64e6d98`
in six caller FDEs. The call at `0x2977ec4` links the existing
[revm SSTORE host](../RE-011-i3921-revm-host-sstore-2977910/README.md) to this instance.
This scan covers one addressing mode. [target.tsv](target.tsv), [rust.tsv](rust.tsv)
and [baseline.tsv](baseline.tsv) preserve the disassemblies and raw bytes.

| Target reference | Count | Corresponding compiler symbol |
|---|---:|---|
| `0x3ed6d80` | 1 | hashbrown map entry |
| `0x64dfa78 → 0x64ffe90` | 2 | foldhash global seed storage |
| `0x3d48970` | 2 | raw account read |
| `0x64df4a0 → 0x635de30` | 2 | jemalloc sdallocx |
| `0x3d48700` | 1 | raw slot read |
| `0x46ef2f0` | 2 | hash_one for the warm key |
| `0x64e68e8 → 0x43bc980` | 1 | journal RawVec growth |

The direct fields are `R_X86_64_PLT32` and GOT fields are `R_X86_64_GOTPCREL`.
The target GOT cells above have `R_X86_64_RELATIVE` addends. Two additional
`call [rax]` instructions at offsets +0x3b8 and +0x6a1 dispatch error cleanup through
runtime data. Their targets remain unresolved. This comparison gives no new credit
for callees, the data itself, unwind instructions, the original crate graph or final
ELF placement.

## Differential test

[vectors.py](vectors.py) uses the repository's
[concrete x86 evaluator](../../../tools/re11_storage_cache_load115.py) with its
4,200 deterministic cases. The inputs and expected outputs for [runner.rs](runner.rs)
come from the synthetic cases and the evaluator's instruction results. The evaluator
also checks its Python model. Only the instruction results supply the expected columns.
The target evaluator stubs allocations, reader boundaries and error disposal.
The linked Rust runner provides the two reader boundaries and checks the actual address
and slot at each call. The returned slot, cold/skip status, resulting original and present
values, transaction match, cold flag, read sequence and new journal entry are compared.

This is a logical projection. Only the queried key and its access-list membership are
materialized in Rust. Transaction IDs use equality classes. Status, optional account
ID and boolean inputs use the tested bits or zero/nonzero classes. Synthetic out-of-range
reader tags use the observed branch result and synthetic error kind 7 becomes kind 4.
2,942 inputs include at least one noncanonical tag, boolean or transaction encoding
under the checks in `vectors.py`. No invalid Rust values are constructed. This comparison
excludes unrelated buckets, allocation, padding, destructor payloads and exact pointer
identities. The full case generator and the projected corpus hash are pinned in
[records.json](records.json) and [vectors.json](vectors.json).

All 4,200 projections agreed. There were 1,239 occupied and 2,961 vacant entries.
1,319 returned warm, 1,611 returned cold and appended a journal entry, and 1,270
skipped a cold access. 3,207 made no DB call, 318 read only the account and 675 read
both account and slot. A build bypassing the account guard must disagree on read order.

## Reproduction

Run from the repository root on Linux x86-64 with the authenticated node and
offline Cargo cache. [offline.log](offline.log) records the toolchain. Rust 1.95.0,
LLVM 22.1.2, edition 2024, opt-level 3, overflow checks and ThinLTO are used. The
two existing Cargo locks in [build.sh](build.sh) pin revm, alloy-primitives 1.7.3,
tikv-jemallocator 0.6.0 and the local anyhow 1.0.86. The engine and driver each use
16 codegen units and the loader uses four. The object-only driver suppresses the
link step. The test executable is linked normally. Use Python 3.12.3 with pyelftools
0.33 and Capstone 5.0.7.

```sh
p=research/work-items/RE-011-i3918-storage-adapter-115
w=$(mktemp -d)
bash "$p/reproduce.sh" "$PWD" "$w"
for f in bodies.bin target.tsv rust.tsv baseline.tsv vectors.json; do
    cmp "$p/$f" "$w/evidence/$f"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The production checks ran separately with one job and a separate target directory
per tree. To reproduce the pre-fix failure, use the pinned base with only the new test
copied in. Then run the same test and the focused suite on the modified checkout.

```sh
export CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
old=$(mktemp -d)
git archive 7f21f18d2f99514a8d8d5c84635931ecb883bada src/evm \
  src/node115-child-reserve-fold src/node115-evm-precompile-outcome-names \
  src/node115-evm-tx-type-names src/node115-read-precompile-result \
  src/node115-sstore-warm src/node115-token-id src/node115-transient-rollback-branches \
  src/node115-sponge-permutation | tar -x -C "$old"
ln -s "$PWD/research" "$old/research"
cp src/evm/tests/storage_adapter_115.rs "$old/src/evm/tests/"
CARGO_TARGET_DIR="$old/before-target" cargo +1.95.0 test --offline --locked \
  --manifest-path "$old/src/evm/Cargo.toml" --test storage_adapter_115  # expect both failures
export CARGO_TARGET_DIR="$old/after-target"
cargo +1.95.0 test --offline --locked --manifest-path src/evm/Cargo.toml --test storage_adapter_115
cargo +1.95.0 test --offline --locked --manifest-path src/evm/Cargo.toml --lib --test fork_state_adapter
```

[before-redacted.log](before-redacted.log) records two failures. After these two
fixes [after-redacted.log](after-redacted.log) records two passes and
[scope-redacted.log](scope-redacted.log) records 64 library and three adapter passes.
Only scratch path prefixes were shortened. These results cover the isolated changes
against the pinned base. No component or milestone gate is requested. The next
question is how the other loader instance behind GOT `0x64e6d90` differs at the
database boundary.
