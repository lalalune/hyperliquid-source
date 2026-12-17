# RE-009 · From selected EVM checkpoint to owned live database

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

Which directory is cleared, what happens on failure, and where does a
cache refresh go after the copy? This extends the
[height investigation](../RE-009-node115-restore-height/README.md),
[owned native open](../RE-009-node115-owned-native-open/README.md) and
[cache selection](../RE-009-node115-checkpoint-hash-cache/README.md).
The new entry point is [OwnedHome::from_checkpoint](../../../src/node115-db/rocksdb-checkpoint/owned.rs).
The caller supplies both directory operations for a private offline tree.

## Static observations and interpretation

* At 0x38b3830 the owned descriptor is already present. 0x38b38bb
  calls 0x1500a60 for the home directory check. The shard tag at
  0x38b38d7 is 2. The format arguments at 0x38b38e1 and the literal
  at 0x38b3914 give a slash even if the home ends with one. The second
  check at 0x38b392f gates removal of the rendered EvmState directory.
  At 0x38b3956 the null schedule argument to 0x1561530 selects the
  defaults at 0x467738 (1 ms, 50 ms, 1 s). This reaches recursive
  removal at 0x5ca0ef0. The nonzero result is disposed of at 0x38b3966.
  The 48-byte descriptor continues through 0x38b3985 and the restore
  return at 0x44687da–0x44687e2. The reconstruction acquires ownership
  before the probes and continues to the copy even after removal fails.
* 0x446860a calls 0x1505de0. After a second regular-file check and
  parent preparation, 0x1505eca loads R8 from the schedule at 0x465a18.
  R9 is three. The call at 0x1505ee6 therefore gives 0x15612a0 explicit
  f64 delays of 1, 5 and 30 seconds. The first attempt at 0x15612e1
  and the retry at 0x1561411 use 0x64e11f8 → 0x5c9bd10, identified
  as Rust file copy. 0x1561385 calls 0x15ed960 for the duration and
  0x15613c4 reaches clock_nanosleep. The loop consumes eight bytes per
  delay through 0x1561444. The final error is wrapped via 0x14cbdd0
  and reaches the failure path at 0x4468613 (line 310).
  [Restore](../../../src/node115-db/src/db_home/restore.rs) applies
  these delays to sidecar copy only. Tests inject a clock through
  `restore_evm_checkpoint_with_sleep`. The ordinary path uses thread sleep.
* In mode zero the calls at 0x3915eb4, 0x3915ed5, 0x3915ee4 and
  0x3915ef4 connect preflight, restore, hub construction at 0x38b3ad0
  and hash selection via 0x64e9528 → 0x38c2690. Mode one does the same
  at 0x434bb32, 0x434bb4f, 0x434bb5e and 0x434bb73. Both transfer
  the same row from restore RSI to hash RDX (rsp+0x48 and r13,
  respectively). Loads at 0x38c26ea and 0x38c26ee pick up its path
  at offsets 8 and 16. The saved pair is reused at 0x38c2927 before
  the call to 0x38c2580. A refresh consequently writes the selected
  source row. A mirrored sidecar can retain the earlier malformed bytes.

## Comparison and limits

[Records](records.json) retain raw bytes, relocations and observations.
The preflight comparison includes acquisition and callback handling
(939 rebuilt bytes against 657), restore has 2,099 against 2,434 and
sidecar copy includes the retry loop (1,149 against 431). These scopes
differ. The String formatting helper at 0x37be6f0 agrees on 16 raw bytes
and all 20 after masking one GOTPCREL operand at offset 16, addend −4.
The slot at 0x64df720 resolves to 0x167fa70 (Formatter::pad). This
helper already has coverage elsewhere. No new byte windows are claimed.

The [initial build](initial.json) had a 1,101-byte copy projection.
After adding the [explicit snapshot path](../RE-009-node115-current-evm-snapshot/README.md),
both rebuilt directories gave 1,149 bytes. Only this uncredited function's
source bytes, hash and relocations changed. The target and all three
other comparisons are unchanged. The original logs precede the reruns.

The fixture assumes disjoint source and live trees, stable UTF-8 paths
and a single owner. Terminal errors use io::Error in place of the node's
wrapper and panic. Concurrent filesystem changes, permissions, durability,
historical compatibility, native command execution paths and full component
identity remain unverified.

## Evidence

Change types: non-ui

Test results: Two target directories, Rust 1.95.0. Each ran 38 database
tests and two native checkpoint tests in both debug and release.
The new verifier decodes 12 complete FDEs and rejects 186 instruction
and data mutations. The earlier height verifier also passed its 99
controls. Their coverage overlaps.

Proof of change: [Tests](../../../src/node115-db/tests/restore.rs) cover
success at each delay, exhaustion after four attempts, marker preservation
and suppressed height writes. The [native probe](probe.rs) restores
both modes into empty and stale trees. It interrupts the first removal,
preserves an Exchange sibling and checks hard links by SST inode. A
native read survives dropping the home. The Ea row containing 0x80
contributes 92 bytes, and the rebuilt sidecar decodes at the source.
The mode-one mirror has a distinct inode and still contains the old
bytes. Four denied removals still reach the injected copy failure,
which suppresses the height and allows lease reacquisition.

Runtime logs: [Offline tests, native probe and comparisons](validation.txt).
Only static reads of the captured artifact were used. With cached
dependencies, run from the repository root

```sh
set -e
p=research/work-items/RE-009-node115-owned-evm-restore
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Publication integration rerun

[The configured writer](../RE-009-node115-checkpoint-publication/README.md)
shares the restore sequence with the original native fixture. The
compiler now inlines the forwarding method and emits restore_using at
the call from from_checkpoint. The verifier originally stopped on
the previous symbol name. It now follows the direct call to restore_using
and still requires the sidecar and display edges. Compared with
[the prior records](pre-publication.json), the symbol for the 2,099-byte
projection is the only change. Every source byte, relocation, target
record and comparison is unchanged. The [two reruns](publication-validation.txt)
each passed 43 database and two native tests per profile plus the offline
restore probe. The native fixture uses the original entry point.

## Restore metadata rerun

The [metadata changes](../RE-009-node115-restore-metadata/README.md)
caused the compiler to inline the failure-only restore. The previous
verifier stopped before checking the successful branch. It now requires
exactly one failing projection with the live copy and no second copy or
sidecar. It also requires exactly one successful projection with direct
edges to restore_using and both copy helpers, the sidecar, and the same
String formatter. The prior comparison remains in
[pre-metadata.json](pre-metadata.json). Only two uncredited source
projections changed their bytes and relocations. Restore is now 1,944
bytes and sidecar copy is 1,389. The 939-byte ownership projection and
the 20-byte formatter comparison are unchanged.
