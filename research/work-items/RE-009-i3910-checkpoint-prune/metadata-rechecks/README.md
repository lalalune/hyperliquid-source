# RE-009 #3910 · Check the checkpoint kind again before removal and publication

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Do the removal callback and empty-marker publication follow the first
successful metadata result when a checkpoint changes kind?

## Evidence

Change types: non-ui

Proof of change: [Before](before.log) and [after](after.log) exercise the same
seven deterministic Linux statx sequences against independently built Rust.
The existing discovery and restore predicates already model two reads.
The count maintenance loop, standalone Staging::touch and ensure_dirs still
used single-read Path methods. These sites in src/node115-db/src/db_home
now share node115-base/src/metadata_probe.rs through db_home.rs and use
the owned directory argument initializer on second failure.

Test results: [Selected offline output](checks.log) includes 62 tests per
profile in the final two cargo invocations. All five publication mutations
failed as expected. The maintenance replay's skip-directory-check mutation
needed its literal Rust search string updated for the new call. Only that
string changed. All 16 Rust mutants and 26 static target mutants were
rejected. The same 53 prior vectors passed. The six live manifests were
refreshed for the affected inputs after focused replay. No sort rebuild
or new comparison credit is implied.

Runtime logs: [Target instructions and relative slots](bytes.log),
[release and debug checks](checks.log), [seven cases](after.log).
No captured code was run. Coordinates below are linked ELF VAs with
exclusive ends. GNU binutils 2.42, Capstone 5.0.7, Python 3.12.3 and rustc
1.95.0 on Linux x86-64.

## Observations and interpretation

* In FDE 0x38c51f0..0x38c56e4, 0x38c5498 loads R14 from
  0x64e0928. The call at 0x38c54e6 uses the row's string. Zero at
  0x38c54eb skips the retry call at 0x38c550d and reaches row cleanup.
* The parent probe at 0x1502178 and the touch parent at 0x1505afa
  use that same slot. The marker probe at 0x1505a69 uses 0x64e0950.
  True jumps past the write, false reaches parent preparation. The
  [restore records](../../RE-009-node115-restore-metadata/README.md)
  also bind the inlined write and temporary path probes.
* The two 291-byte FDEs 0x1500a60..0x1500b83 and
  0x1500d20..0x1500e43 each call through 0x64e0930, resolved to
  0x5c9c810. Tag 2 on the first call exits false. Otherwise the second
  result supplies mode bits masked by 0xf000, compared to 0x4000
  (directory) or 0x8000 (regular file). Only second failure reaches
  the state read at 0x1500b09 or 0x1500dc9. See the
  [predicate checks](../../RE-009-node115-checkpoint-probes/README.md).
* Consequently prune cases 1 and 2 (second absent or file) must bypass
  height 7 and continue to 6. Case 3 (first absent) stops at one lookup.
  Case 4 (file then directory) must visit 7. Touch cases 5 and 6 (file
  then absent or directory) request one move. Case 7 (stable file)
  requests none. The probe redirects only the specified lookup to an
  absent sibling or opposite-kind inode. It arms pruning after row 8
  so discovery does not consume the event. No callback removes a row
  or executes a command. Only a scratch directory is used.

## Reproduce

Run at repository root. For the negative baseline run the identical probe
against the base sources. The logs omit absolute build roots and thread IDs.
The CHECK script commands in checks.log are recorded on lines starting
with +. Run the mutation sweep with no concurrent edits to publish.rs
because it temporarily substitutes and restores that file.

```sh
p=research/work-items/RE-009-i3910-checkpoint-prune/metadata-rechecks
bash "$p/bytes.sh"
bash "$p/run.sh"
python3 -B research/work-items/RE-009-node115-restore-publication-staging/verify.py
python3 -Bu research/work-items/RE-009-i3910-db-home-maintenance-restore-emulation-115/verify.py --check
```

The original make verify passed. Base make catalogue-check failed in
tools/byte_progress.py:498 on overlapping windows, including both
node115-sysroot-data-63f3c50 and node115-vaults-relro-63f3c50 at
0x63f3c50..0x63f3c68. No registry changes. No masks, new compiled
windows, gate changes or whole-node equivalence claims. The probes
model lookup outcomes only. Actual scheduling, publication durability,
error object identity and linked call layout remain open. Next check
the backup preflight against the shard marker and live-home predicates.
