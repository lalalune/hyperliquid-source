# RE-009 #3910 · Opening the selected EVM state before checking the named root

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This packet tests the reconstructed Rust path against the
[startup branch order](../RE-009-i3910-native-state-path/README.md),
[exact-height selector](../RE-009-i3910-startup-selector/README.md) and
[four predicted root inputs](../RE-009-i3910-native-state-fixture/README.md).
It adds no registry windows. No captured program ran.

## What is connected

The [entry point](../../../src/hl-node/src/cli/evm_checkpoint/named.rs)
is `CatchUpPeers::restore_named_state_native`. The caller provides a stream,
the vote check and a fresh absolute path under a private parent. The tests
use in-memory streams. The two sibling names `incoming` and `live` and the
exclusive directory reservation are local ownership choices. No existing
destination is removed on admission. A later failure may leave an incoming
receipt or a built live shard. Retries use a fresh path.

| #115 observation | Rust path and tested distinction |
| --- | --- |
| `0x5646a09..0x5646ba2` | Decode the worker frame and require the admitted height. Rescan completed checkpoint directories. Pass the exact selected candidate to the builder, even when an earlier publication helper returned successfully. |
| `0x434b9f0` → `0x44681e0` | Restore in mode one, retaining the backup. Open the live EVM hub. Read the three cache records at the selected source. On a miss, rebuild all three from the live handle. Stage a pretty JSON refresh on hits and misses. A publication error remains diagnostic. |
| `0x5646ba8..0x5646cad` | A chain mismatch occurs after the build and before capture. On agreement the worker passes the original bytes to the complete named reader. Require the height, all 59 Exchange slots and all 16 Locus children. Use the restored triple for slot 31 and check the resulting root. |
| `0x41c526f..0x41c5273` | The digest path compares a zero digest on serialization failure. A missing projection or unreadable state is a different failure and cannot obtain this fallback. |
| `0x38c2e00` and `0x3915d30` | Automatic save checks the completion marker. An explicit private destination forces replacement. Save and reopen rescans the live home at exactly the requested height, then restores in mode zero. No neighbor or returned directory string substitutes for the scan. |

The [live state](../../../src/hl-node/src/gossip/evm_state.rs) owns the hub.
The hash tuple describes the instant of the join. The
[tests](../../../src/hl-node/tests/native_state.rs) cover a valid stale tuple,
missing sidecar, failed refresh, wrong chain, wrong height, incomplete
input, a preexisting root, and two valid but noninterchangeable views of
the state. Changing only the round byte or one EVM row changes the expected
root. The live owner stays usable after a successful reopen.

The fixture is synthetic. The independent reduction shares 1,859 invariant
leaf hashes with the Rust implementation. It does not authenticate a
network checkpoint. The adapter starts from an admitted vote and caller
transport. It does not replace the separate local Engine checkpoint format
or establish post-join execution, concurrent mutation or durable behavior
for other shards.

## Which argument cache is forced

The [pre-merge link log](before-merge.log) records a concrete discrepancy.
The debug executable with a standalone directory cache contained both
`node115_db::owned_db_home::directory::BUILD_MODE` and
`node115_base::build_mode::ARGUMENTS`, each 32 bytes. The
[#115 caller census](../RE-009-i3910-arguments-force/README.md) finds 140
selected operands and 45 forces of one cell. The
[directory owner](../../../src/node115-db/src/owned_db_home/directory.rs)
therefore uses the real base crate with the `shared-arguments` feature
enabled by hl-node. The standalone build remains available for the
independent DB probes. The default and shared DB tests both run.

In the [merged debug link](link.log), the owner adapter calls through a
RELATIVE slot to the base getter. Its first argument to LazyLock dereference
points to the only named cache. The cell's first relocation reaches a
FnOnce shim whose first call is the base initializer closure. The initial
image agrees with the 32 bytes at `0x64f01c0`. An
[initial rejected expectation](link-negative.log) assumed a zero state
word. Reading both ELFs gives 3 at +24. The link check now verifies that
word and the separate initializer relocations. That [earlier optimized comparison](../RE-009-i3910-arguments-force/README.md)
records a size difference. The [new optimized link](../RE-009-i3910-process-lock/)
uses the actual factory and shared iterator. It recovers the full 2,364-byte
shape under one ThinLTO profile and preserves the control results.

## Which directory names are occupied

In #115 the directory constructor calls `0x1560e30` through the slot at
`0x64e11e0`. Cleanup reaches `0x1570bf0` through `0x64e10a0`. Both
use the lock at `0x64ffe60` and the tree at `0x64ffe68`. The
[constructor and release comparison](../RE-009-i3910-arguments-link/README.md)
distinguishes last-strong release at `0x1697d00` from constructor unwind at
`0x1696780`. The original integrated build shared the argument cache while
retaining a DB-only map. It accepted duplicate claims across the two APIs.

The feature-enabled constructor now acquires
`node115_base::registration::Registration::strict("OwnedDbDir", &dir)`.
The [four cross-API tests](../../../src/node115-db/tests/shared_registration.rs)
cover both claim orders, a surviving weak reference after the final strong
owner, fallback renaming, a failed second acquisition and equality of
joined keys even when the group boundary differs. The standalone build uses a standard Rust mutex with
poison recovery. The node enables `tokio-supervision` and already depends
on parking_lot. Its name registry now uses the same one-byte lock convention
as the observed instructions.

The [previous CLI](link-registration.log) retains the cache adapter. The
linker discards the unused directory constructor there. In the
[native_state test executable](registry.log), `OwnedDbDir::new` loads the
strict constructor from a RELATIVE slot. The directory's drop glue calls
the token drop glue on two paths. The strict constructor and the token
destructor both pass `0x1e41670` to the mutex lock. The checker also
[rejects the older test link](registry-negative.log) containing the
standalone map. None of these addresses is reused to predict #115.

The [new CLI](link-byte-lock.log) and [native_state](registry-byte-lock.log)
links use the argument factory directly. In the test link the only
registry at `0x1e55db0` backs both directory acquisition and release.
[The checker](byte_lock.py) follows both guard paths to RawMutex and
verifies the byte compare-exchange operations in both atomic wrappers.
Guard dereference adds eight bytes before access to the BTreeSet. The
[old mode](reject-new-link.log) and [new mode](reject-old-link.log) reject
the opposite link at their initializer checks, before mutex validation.
The [optimized comparison](../RE-009-i3910-process-lock/) exercises the
integrated source in an independent link. Its slow lock and tree helpers
remain separate comparisons.

## Reproduction

Run in the repository root on Linux x86-64 with Rust 1.95.0, the locked
offline dependencies, Clang and libclang, GNU binutils, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. RocksDB requires a writable temporary
filesystem that supports hard links. Only independently built tests run.

```sh
p=research/work-items/RE-009-i3910-native-join
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/SOURCES.sha256"
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1
export CARGO_PROFILE_DEV_DEBUG=0 CARGO_TARGET_DIR="$PWD/work/native-join"
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test native_state -- --test-threads=1
cargo build --offline --locked --manifest-path src/hl-node/Cargo.toml --bin hl-node
python3 -BO "$p/link.py" "$CARGO_TARGET_DIR/debug/hl-node"
cargo test --offline --locked --manifest-path src/node115-db/Cargo.toml --features shared-arguments --test shared_registration
found=0
for test_bin in "$CARGO_TARGET_DIR"/debug/deps/native_state-*; do
    if [ -x "$test_bin" ]; then found=1; python3 -BO "$p/link.py" --byte-lock "$test_bin" || exit 1; fi
done
test "$found" = 1
```

Use an empty build directory so stale test binaries cannot enter the loop.

The [Linux x86-64 replay](linux-50.log) checks the [387 inputs](SOURCES.sha256)
before and after the run. All 10 native state tests passed. The engine
test confirmed that a refused EVM block leaves state unchanged. The DB
suite passed 241 tests with the shared argument cache and staging RNG
enabled, including [single-table lookups](../RE-009-i3910-sstlookup45/).
These runs overlap earlier checks. Reproduce the last two commands with

```sh
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib refused_evm_block_tests -- --test-threads=1
cargo test --locked --offline --manifest-path src/node115-db/Cargo.toml --features shared-arguments,staging-rng -- --test-threads=1
```

The checkout in the log identifies the base before the listed inputs
were applied. The original log has SHA-256
`7ad5a97d8cbd9eb0c5ce1e29b397ff7ff33e12f9b2e00b245afae5f0d77db525`.

The [integrated table reader](linux-44a.log) adds the [SST codec and
dictionary tests](../RE-009-i3910-sst44/) to the previous source set.
All [327 inputs](sources-44a.sha256) were verified before and after the
Linux x86-64 run. Its 175 summaries contain 926 passing executions
including overlap between feature combinations. The only ignored case
[passed with explicit opt-in](large-44a.log) using the 256 MiB fixture.
The [CLI](link-44a.log) and [test executable](registry-44a.log) retain
their argument and registration paths. Replaying the 838 archive
attempts against the interpreter export gave zero differences, including
240 injected failures. The nine altered traces were rejected.
The log omits the test executable's checkout prefix and one trailing
blank on each of lines 458 and 459. Its original SHA-256 is
`debe762eaa9591715cd4eaae858cd4d07bfeb1a514f545bd76e7fce45cc44674`.

The [integrated reader run](linux-42a.log) checks [309 inputs](sources-42a.sha256)
on Linux x86-64. They cover the changed sources relative to
`9d68bc560e70d5e8828bffa23a4db6d0be112295`, including the
[LZ4 reader and fixture](../RE-009-i3910-blocks41/) and CLI changes from
`8f061e9c1a1e05161ed3056272ae25fed528b8dc`. The 171 summaries
contain 882 passing executions with overlap across features. The one
opt-in [256 MiB transfer](large-42a.log) passed separately. The [CLI](link-42a.log)
and [native test](registry-42a.log) still use the same argument cache
and registration lock within each executable. Lines 448 and 449 omit
one trailing space each. The raw transcript has SHA-256
`a19af3194b962f49e3f4f5fa598b3acf23a48691707658f8f8ad5f98fe3989ca`.

The [archive admission build](linux-40a.log) checks [301 inputs](sources-40a.sha256)
over `9d68bc560e70d5e8828bffa23a4db6d0be112295`. Both the [CLI](link-40a.log)
and [native test](registry-40a.log) retain their argument and registration
links after the [wire and cache changes](../RE-009-i3910-archive-admission/).
The log contains 871 passing executions in 169 summaries, with overlap
between the feature sets. The [large transfer](large-40a.log) passed
separately. The same 838 archive attempts and digest were reproduced.
Lines 415 and 416 omit one trailing space each. The original transcript
SHA-256 is `ef3dcd7a9510826ab2e98d457ae0d45e8e609add91e3940d99cf82a67b48f649`.

The [linked generator and request replay](linux-38b.log) checks the
[286 inputs](sources-38b.sha256) over `9d68bc560e70d5e8828bffa23a4db6d0be112295`,
including the allocator, [staged publication](../RE-009-i3910-staging-word/)
and [snapshot request defaults](../RE-009-i3910-rmp37-l4/). All 865
executions in 169 summaries passed. These overlap across features. The
one opt-in case also [passed separately](large-38b.log) on a 256 MiB
synthetic loopback transfer. Both the [CLI](link-38b.log) and [native
test](registry-38b.log) passed their linkage checks. The archive trace
again matched all 838 attempts and the digest below. Lines 400 and 401
omit one trailing space each. The original transcript SHA-256 is
`809f1bf875f9e0003a38f7feb9badca5baf564f30440998e4650859cfd12da6f`.

The [WHYPE and account replay](linux-37b.log) checked the [157 source
inputs](sources-37b.sha256) including the matching-code early return. All 843
test executions passed across 168 summaries. Both the [command-line
binary](link-37b.log) and [native test](registry-37b.log) passed their
linkage checks. The 838-attempt archive trace was byte-identical to the
account deletion replay (SHA-256
`2abd971f6bec023744840455d259f4ee3c72b0be6c17f1cfc0311d005908b3ab`).
Lines 251 and 252 each omit one trailing space from raw log SHA-256
`5aea04caa58796cd0426b37e47cd0417a2a8d8f46aa5bb9a25b3fa0d728f46c0`.

The [account deletion replay](linux-37a.log) checked [157 inputs](sources-37a.sha256)
including the EVM contract and account changes. It passed 843 test executions
and 838 archive comparisons. The [command-line binary](link-37a.log)
and [native test](registry-37a.log) retain a single argument owner and
byte lock. The raw log SHA-256 is
`6a0bf4570c90a9479db6ebf52a7f5668113d27a9911021d6bdbeeef189987a60`.
Lines 408 and 409 each omit a trailing space.

The [byte-lock run](linux-byte-lock.log) checked [154 source inputs](sources-35c.sha256)
over the cached checkout at `f38c59b0144e93ca2a9c3a81fa51678e0bbf7b21`.
It recorded **843 passing test executions** across 168 result summaries.
In addition to the same 627 checks enumerated below, it exercised the
base crate with supervision (101) and without (84), owned DB open (18)
and checkpoint discovery (13). These configurations overlap. The archive
trace comparison also passed for all 838 attempts. Lines 404 and 405
each omit one trailing space. The raw transcript SHA-256 is
`14d4a76e05c7bcc37ff9d6a55f07cc999fb2de8b7ae04fe231a69027326ac142`.
The commands in the transcript include the additional test selections.

The [preceding Linux run](linux-current.log) checks the overlay against
[151 input hashes](sources-34f.sha256). It includes 10 join tests, 72 related
node tests, 20 checkpoint-hash, 46 and 35 archive, 22 RocksDB, 194 and
197 DB, 22 writer and 9 runtime test executions. All **627** passed.
This is a sum across overlapping feature combinations. The
[initial run](linux-missing-fixture.log) exposed a missing
`RE-011-i3918-system-transactions/chains.txt` build input. The replay
added the 1,210,479-byte file from `5ca6a3f53f`. The corresponding
[CLI executable](link-current.log) and [test executable](registry-current.log)
satisfy the same cache and registration checks. The new test registry
is `0x1e47a70`. For the untrimmed log restore one trailing space on
lines 397 and 398, SHA-256
`09d2ab638dcfdda019a9d34a737906dcdbd30ce5eea669686b809136fd523f6d`.

The [registration rerun](linux-registration.log) checks [90 named inputs](sources-34b.sha256)
after the overlay. All 624 test executions passed, including 194 in
the standalone DB and 197 in the shared configuration. Four new cases
exercise cross-API ownership and one standalone-only case drops out.
The commands also include the 838-attempt archive comparison.
Two interrupted subprocess test lines (273 and 274) omit one trailing
space each. Restoring those spaces yields the raw transcript digest
`2031c5a87028147a04fe1b00d44f397a1cde6b057b42586c76b2f08eac407e8c`.

The [earlier Linux transcript](linux.log) includes the broader test commands.
The cached build checkout reports its own HEAD. The second source check
after applying the overlay is the [89-file input list](sources-34a.sha256)
from the candidate at `c26704e81e104b5738a84c957f8f538df3b04088`.
The first list checks the previous inputs. None of the seven additional
Foundation data registrations affects compilation. Results include 10
join, 70 related node, 20 checkpoint-hash, 22 RocksDB, 46 and 35 archive,
194 DB tests in each feature configuration, 21 writer and 9 runtime test
executions. That is 621 executions across overlapping configurations.
The archive trace also compares 838 ordered attempts, including 240
injected failures, across 119 events. Link addresses may change with
dependencies and build paths. The checker resolves symbols and loaded
addresses afresh.

The integration changed the re-export list in `connections.rs` and the
DB manifest. Those files are also hashed by two existing packets. The
[compatibility replay](compatibility.log) retains both previous digests
and the source hashes, commands and test results used to update the
manifests. The first library test build lacked the new upstream
account-class TSV on the cached builder. Supplying the pinned 2,421-byte
file allowed that test and both quoted-path integration tests to pass.
The quorum tests and all eight shell-runner tests passed as well.
