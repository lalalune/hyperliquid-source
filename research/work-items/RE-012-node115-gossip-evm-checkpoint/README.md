# RE-012 — When does a gossip checkpoint become discoverable?

Component `node-runtime`, Linux x86-64 node #115. ELF virtual addresses
are hexadecimal. The reference is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Worktree base `043140db1f03cf49f10d462436a5f385ad28abb3`.

## Evidence

Change types: non-ui

Proof of change: [The receiver](../../../src/node-runtime/src/connections/checkpoint.rs)
now drives [page receipt](../RE-012-node115-gossip-evm-receive/), cleanup,
compaction and marker publication on one stream. [The application tests](../../../src/hl-node/tests/gossip_checkpoint.rs)
pass an admitted connection through greeting, listener snapshot, receipt,
discovery and reopen using temporary storage. An invalid second page removes
only the failed height. The initial run of the existing application tests
blocked loopback sync and six other cases on a missing EvmStateStorage
column family. [The engine](../../../src/hl-node/src/engine.rs) now uses the
default family for its two raw accesses, as required by the open trace
below. The [existing persistence test](../../../src/hl-node/tests/e2e_node_runtime.rs)
still checks the stored values.

Test results: Both builds agree on 384 event traces, next unread frames and
the linked runtime object. The input archives have equal code members and
different lib.rmeta members. All 97 runtime, 20 selected application and
24 focused Python tests passed on rerun. Inventory reproduction and the
catalogue check passed. The repository-wide run has separate failures in
digest, checkout and census tests. No full-scope gate is requested.

Runtime logs: [Offline validation](validation.txt) includes initial failures,
the two link runs, member hashes and test results. Only rebuilt code ran
with loopback sockets and synthetic inputs. No captured execution, external
network, real node state or keys were used.

## Observations

* In 2ad7140, R13 receives the height at +460. R14 and R13 feed 25d3e50
  at 2ad8fcb. The result at +5b0 supplies both words to the mode check.
  A directory takes the warning at node/src/evm_kvs.rs line 117, column 9,
  then a second probe. Only two positive results reach 1561530 with
  `remove_dir`, length 10 and ECX=0. A nonzero return is disposed through
  its first vtable entry. Both paths continue. The normal mode tests mask
  with f000 and compare with 4000 for a directory and 8000 for a regular
  file. A false result alone does not establish absence.
* The saved words at +5e8/+5f0 feed 1692ab0 and later 25d3e50. The two
  formatters use a display wrapper with a pointer and length at +8/+10,
  template 434739, then 43aa84 with an unsigned decimal height. The result
  is `{home}/checkpoint/{height}`. The directory comparison preserves
  trailing separators, the empty home and the whole u64 range. See the
  [separate storage instances](../RE-009-node115-storage-abci-logic-byte-matches/).
* The open path sets the first option byte through 5d34c50 and invokes
  60b2170 through 5d34c70. Selector 2 at 2ad91cf reaches 1696db0 and
  appends `/EvmState`. The call at 2ad9269 reaches 2a0e110. At 2a0e318
  RCX points to byte zero at 6026d8. The signed table at 6012ec selects
  2a0e82e. 2a0e845 uses slot 64e6f90 → 5d33cb0, the same plain open as
  3d5f2c3 and 582896e in [the owned open trace](../RE-009-node115-owned-native-open/).
  No extra column family is supplied. Raw snapshot keys, including any
  prefixes, pass through unchanged. This says nothing about a logical key's
  suffix codec or compatibility with older synthetic fixture files.
* Done calls through 64e6f68 with the same +678 handle as submission and
  two null pointer/zero length pairs. 5d34700 selects vtable +230. The
  surrounding timer moves to stack +8c0, then argument +1a0 associated
  with `compact_duration` at 44bc35. This supports whole-range compaction.
  There is no status test by the Rust caller. No dynamic vtable target
  or particular compaction outcome is inferred.
* 2ad9749 uses selector 2 at 1696b90. The stored `EvmState` name has
  length eight. On these ASCII bytes 141d9ea..141d9fc flips bit 5 only
  for lowercase letters. The [typed marker](../RE-009-node115-db-shard-guards/)
  is `CHECKPOINT_COMPLETE_EVMSTATE` under the height directory. At
  2ad9768, 1505a50 skips an existing regular file. Otherwise it prepares
  the parent and can call 15024a0 with an empty span. A returned error
  is disposed at 2ad9779. Success therefore does not guarantee discovery.
* 2adb3bb drops the database after the marker attempt. 2adb3ec sets tag
  44. Failed reads and submissions drop the database at 2ad9a4d. A failed
  open skips that drop. Tag 3e takes the diagnostic and a single directory
  test at 2ad9d52, with best-effort removal before returning the error.
  Additional call edges in 2cad9b0 and 5a64aa0 corroborate shared helpers.
  The detailed branch projection covers the first worker only.

## Comparison and limits

[verify.py](verify.py) disassembles 36 full FDEs and retains 1,102
instructions, 65 call/data edges, 19 slots, locations and literals in
[records.json](records.json). [flow.py](flow.py) steps the selected
control flow with supplied helper results. It assumes a ready poll,
ordinary allocation and logging, and a usable marker parent. The earlier
packet supplies frame and one-row admission semantics. It abstracts
duration arithmetic and native database internals. [cases.txt](cases.txt)
contains the case, flags, event string and first byte of the next frame.
D/R are directory check/removal, O/S open/submission, C compaction,
F/M regular-file check/marker attempt and X handle drop. The six cases
and six flag bits are defined in [replay.rs](replay.rs). Inverting each
of 14 branch decisions changes the selected path in at least one control.
The Rust fixture exposes callback order, not internal disposal instructions.

[paths.py](paths.py) follows source RELA symbols and target displacements.
The first two rows are new runtime entries. String display is a rust-alloc
dependency. Borrowed display was already registered. All 305 single-byte
mutations break either fixed-byte agreement or a checked binding. Each
mask spans exactly four bytes. [rebuilt.hex](rebuilt.hex) is compiler output.

| FDE | Raw equal | Outside relocation fields |
| --- | ---: | ---: |
| 25d3e50 directory | 166/201 | 165/165 |
| 25eb3b0 owned directory display | 49/61 | 49/49 |
| 2506030 String display | 16/20 | 16/16 |
| 1696d50 borrowed display | 19/23 | 19/19 |

The [initial local variable](initial.patch) gave a same-size [body](initial.hex)
with 13 different fixed bytes. Factoring the first format into the same
base method as in the earlier storage projection restored stack ordering.
This proves neither a unique source expression nor identity of the two
workers, filesystem primitives, logging, native storage or linked binary.
The application fixture uses its own persistent map and records compaction
as a callback. The runtime never directly deletes files. Greeting hash
admission, join and startup caller behavior remain outside this boundary.

## Reproduce

Use Bash at repository root, rustc 1.95.0, binutils, Python with Capstone,
and the cached locked allocator from the [page build](../RE-012-node115-gossip-evm-pages/).
The paths below must be independent. The linker preserves ThinLTO objects.
The optional initial patch describes only the old control in a disposable
copy. The verifier compares the archived negative body by default.

```bash
set -e
d=work/runtime-gossip-115
p=research/work-items/RE-012-node115-gossip-evm-checkpoint
export TMPDIR=/dev/shm CARGO_BUILD_JOBS=2
bash research/work-items/RE-012-node115-gossip-evm-pages/build.sh "$d/evm-pages-clean"
for n in 7 8; do
    CARGO_HOME="$PWD/$d/offline-home" CARGO_TARGET_DIR="$PWD/$d/build$n" \
    CARGO_PROFILE_RELEASE_PANIC=unwind CARGO_PROFILE_RELEASE_LTO=thin \
    cargo +1.95.0 build --offline --locked --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
python3 -B "$p/verify.py" "$d"/checkpoint{7,8}
(cd "$p" && sha256sum -c MANIFEST.sha256)
export CARGO_TARGET_DIR="$PWD/$d/target"
cargo +1.95.0 test --locked --offline --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib --test cli_and_workspace --test gossip_override --test e2e_node_runtime --test gossip_checkpoint
```

Next question: which greeting bytes supply the compared digests and height
before 2ad8ea8 enters this checkpoint path?
