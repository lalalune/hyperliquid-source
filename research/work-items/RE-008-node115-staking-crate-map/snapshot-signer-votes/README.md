# RE-008 #3928 staking · selected owner rows to peer jail votes

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base ffeb7d184fbefbd1ef703b97b2689904a1f717c3. Before this change
the peer caller needed externally projected weights. ValidatorLifecycleState
now accepts [selected owner stakes](../selected-owner-weights/README.md),
resolves current profiles and submits the resulting signer weights to the
same tracker and deadline path as the precomputed API.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 and GNU binutils
run the following. Use a fresh ignored output directory.

```sh
p=research/work-items/RE-008-node115-staking-crate-map/snapshot-signer-votes
bash "$p/replay.sh" work/check-signer-votes
cmp "$p/abort.hex" work/check-signer-votes/abort.hex
cmp "$p/unwind.hex" work/check-signer-votes/unwind.hex
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

offline.log records locked offline builds and checks, toolchain, source
hashes and linked VA samples. No captured code execution. comparison.json
records both full extents, section-relative and object offsets, caller
relocations and unmasked results. Both hex files contain compiler output.

## Evidence

* 0x3c3c552..585 selects the epoch and passes state in rcx via slot
  0x64e8d08. 0x42254aa calls 0x3bcb9a0 with this state. The 0x3dbfff0
  collector checks state +0xd0. The ring hit uses stride 0x70 plus
  0x18, then profile +0x3c. A null lookup selects the original address
  at 0x3dc0262 and 0x3dc05cf. Both paths preserve weight at row +24.
* 0x3bcbaaa routes short input through 0x436ca80, moving only strictly
  smaller 20-byte keys. At 21 rows the sort changes to slot 0x64e92c8.
  Stable ordering on that larger path is inferred, not fully verified.
  Call 0x3bcba08 reaches the complete FDE [0x3d99000,0x3d99138).
  Adjacent equality uses 16+4 bytes. Both swaps retain the later full
  row. The write to vector length precedes the final ret. The caller
  passes the map at stack +0x28 to 0x368fa30 at 0x3c3c767.
* One registration candidate for the coordinator, keep_last_signer_weight
  at file offset 0x3d98000, 312 bytes, abort.hex offset zero. Treat as
  shared alloc Vec::dedup_by specialization with local comparison and
  swap. The body has no calls, external data references or relocations.
  The Rust caller has a PLT32 relocation at +0x39e in both abort builds.
  Whole caller layout and linkage remain open.

## Results and limits

One distinct body, 312/312 raw equal with panic=abort on two independent
release builds, zero masks. The unwind variant matched 198/312 bytes,
with different loop block placement. This local flag result cannot establish
the original global panic strategy. Each single-byte corruption was rejected.
80 staking tests and 12 Python checks passed (Python also reruns four Rust
tests). The previous live-jail-actions/replay.sh still rejects all three
Rust mutations. New cases include a strict crossing after floor division,
rotation, protected fallback voters, weighted median and collisions on
either side of the sort threshold. The protected guard is evaluated before
pure projection for rejected targets. Assumes already admitted inputs.
No component gate requested. Next trace the owner eligibility checks and
row limit in 0x3d5d540 before constructing SelectedOwners.
