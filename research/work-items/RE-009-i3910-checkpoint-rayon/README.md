# RE-009 #3910 · Checkpoint parallel collection

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9f757598e451611aa7126ef988a698cb2985461c`. Can the six calls
between the [checkpoint folds and their row consumers](../RE-009-node115-checkpoint-hash-batches/README.md)
be reproduced from Rayon and the observed table layouts?

## Evidence

ELF virtual addresses, end exclusive. [census.json](census.json) records the
two direct calls per scan (full batch and tail), the downstream calls,
complete FDEs, object and target hashes, relocation symbols and destinations.
[bodies.bin](bodies.bin) retains unplaced compiler bytes in record order.

| Table | Scan → fold | ParallelExtend, 769 bytes | Bridge helper, 790 bytes | Row consumer | in_worker |
|---|---|---|---|---|---|
| Es | 0x3d4a640 → 0x3d4c090 | 0x3d9da90..0x3d9dd91 | 0x3ebe950..0x3ebec66 | 0x43d7470 | 0x3b918a0 |
| Ea | 0x3d4acf0 → 0x3d4be10 | 0x3d9c4c0..0x3d9c7c1 | 0x3ebe630..0x3ebe946 | 0x43d79b0 | 0x3b91300 |
| Ec | 0x3d4b410 → 0x3d4bb90 | 0x3d9d480..0x3d9d781 | 0x3ec15a0..0x3ec18b6 | 0x43d7720 | 0x3b91bd0 |

The three dispatchers have one common unplaced body. The call at +0xab
selects a different worker in each. The worker's base case takes a slice
end using strides 88, 96 and 40 respectively. Its recursive path splits
at the same stride. The Es multiply at 0x3ebe9b3 uses 0x58. Each
consumer calls its own encoder and then 0x36c6100. The dispatcher
reserves with 0x810-byte records. All workers call 0x35c3a40 for list
completion. That 243-byte body agrees in all three builds (216 raw,
215 outside seven fields) and already belongs to node115-i3929-hse-35c3a40.
It receives no new credit.

## Implementation and comparison

[batch.rs](batch.rs) models the key/value rows and their big-endian
preimages, with a separate [record.rs](record.rs) crate for summary
storage and growth. Code uses a shared vector of original bytes as a
one-word handle. The native code object layout is outside this comparison.
The capacity shifted by ten supplies the minimum split size. The fold
collects partial summaries, then merges big-endian wrapping u16 lanes
and saturating counters. The counter form follows the
[ABCI update probe](../RE-009-i3923-abci-lthash-update/README.md).

The dependency comparison uses Rayon 1.10.0 and rayon-core 1.12.1 from
src/node115-db/checkpoint-hash/Cargo.lock (SHA-256
`444bb4a91f872d291322e0f8aa3a14d1fa2a407abd1dabf6eea183d0ea196fc8`).
The existing ABCI probe supplies the allocator ABI. A local Digest initially
gave a direct grow_one and a 774-byte slot worker. The separate record
crate yields a GOT reference through 0x64e8c78 to 0x43bd320.
The 12-codegen-unit builds match the dispatchers and 24-unit builds
match the workers. These are separate compilation results.

* Three dispatchers each give 714/769 raw and 709/709 outside 15 fields.
  Three workers each give 735/790 raw and 734/734 outside 14 fields.
  In total 4,347/4,677 raw, 4,329/4,329 outside 87 fields. Six distinct
  FDEs, four distinct object bodies, zero fully raw-equal windows.
  All six are allocated to storage as vendored-crates dependencies.
* The comparator checks each complete STT_FUNC, four-byte RELA fields
  (PC32, PLT32, GOTPCREL, addend -4), and evaluates S - 4 - P using
  observed target endpoints. It checks GOT bindings, the split panic
  literal and two source locations. The core path agrees. Rayon has a
  different build prefix and directory name, with src/slice/mod.rs
  and 843:40 in both. CIE personality, CFI and LSDA (56 and 24 bytes)
  agree allowing four trailing DW_CFA_nop bytes on worker frames.
  Entry shift, truncation, one flip per byte, shifting each destination
  and shifting each exception table are negative controls.
* The 24-unit dispatchers are 718 bytes. The 12-unit final folds are
  588 vs 639. The 24-unit consumers are 859 vs 688, 837 vs 656 and
  314 vs 656. The controls retain full unaligned object bodies and
  relocation records, dropping build-specific .llvm suffixes from local
  control names. No alignment or coverage credit for these candidates.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU ar
2.42, rustc 1.95.0 (59807616e, LLVM 22.1.2), release ThinLTO,
overflow checks. From the repository root with the locked sources cached:

```sh
set -eu
p=research/work-items/RE-009-i3910-checkpoint-rayon
for i in b c; do
    bash "$p/build.sh" work/chain23$i >work/chain23$i.log 2>&1
    python3 -B "$p/census.py" work/chain23$i >work/check23$i.log
    cmp "$p/offline.log" work/check23$i.log
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The initial recording added --write. Register with
`python3 -B "$p/census.py" work/chain23c --register` then `make catalogue`.
[offline.log](offline.log) records the comparison. Each build passed six
independent Rust tests across the three configurations, including zero
and split inputs, exact maximum, carry and lane wrap. Vendored rayon-core
warned about static mutable references. No captured program ran.

## Remaining gaps

Placement checks operands against #115. They do not reproduce a final link.
The registry worker, allocation routines, thread-local state and error
paths beyond the calls remain separate. No vtable is identified in these
bodies. No claim of original type names, exact scheduling, a complete
storage denominator or a gate change. Next isolate the final merge's
extra 0x810-byte copy and its use of separate counter and lane inputs at
0x3d4c1c1..0x3d4c241.
