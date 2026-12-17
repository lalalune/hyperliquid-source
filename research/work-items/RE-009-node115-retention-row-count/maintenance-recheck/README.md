# RE-009 #3910 checkpoint discovery through count maintenance

Storage, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 4ab6590618c8bf27543eaa28c104d67326973ee5. Addresses are linked ELF VAs.

## Evidence

Change types: non-ui

Proof of change: Previously discovery and ordered-tail stopped before
any path was rechecked. DbHome::prune_checkpoints_with now consumes both
projections and shares the default RocksDB removal retry implementation.
The user of this offline API supplies the single-attempt operation and
clock. Tests only manipulate synthetic directories, with no real waits,
captured execution or checkpoint removal by the method itself.

At 0x38c5217 the call to 0x4468e30 writes the scan result. Negating
the first word detects signed minimum. Overflow goes straight to the
epilogue at 0x38c55ce with the error in RAX, bypassing the success zero
at 0x38c55cc. The keep count is supplied before discovery, even if large
enough to skip every row. The parent verifies the caller's value 100.
The tail collector at 0x38c529f returns 24-byte path records. An empty
tail bypasses logging and removal.

Slot 0x64e0928 resolves to the directory predicate at 0x1500a60
(see RE-009-node115-checkpoint-home-selection). The loop tests every
ordinary path through R14 at 0x38c54e6. False skips the operation.
The true branch passes the pointer and length pair, ten bytes of
remove_dir from 0x4659e8 and zero ECX to 0x1561530. The sibling
RE-009-node115-checkpoint-removal-retries verifier follows that default
schedule for both path lengths. A nonzero result invokes the first
virtual method at 0x38c551d. Both returns join path cleanup and advance
by 24. Interpreting that method as disposal follows the shared error ABI.

## Reproduce

Test results: From the repository root with offline Cargo dependencies.

```sh
q=research/work-items/RE-009-node115-retention-row-count/maintenance-recheck
bash "$q/replay.sh" > work/maintenance.log
cmp "$q/offline.log" work/maintenance.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.log retains tool versions, raw selected instructions,
14 rejected displacement mutations, 85 shared retry controls and seven
tests per profile. The new fixture keeps one of two height-ten rows.
The other still receives four failing attempts. Moving height eight
during its first attempt removes the second occurrence from consideration.
Replacing seven with a file suppresses that visit. Six succeeds on retry
and zero is still visited. Missing, nonnumeric/empty and incomplete
scans propagate through a maximum keep count.

No caller byte credit, full gate, diagnostic formatting, unwind identity,
concurrent filesystem equivalence or archive maintenance claim. The
previous helper length mismatch remains in the removal-retries packet.
Next compare the in-place 32-to-24-byte collector at 0x3d5dab0 and its
skip fold at 0x37c1330 against the integrated Rust build.
