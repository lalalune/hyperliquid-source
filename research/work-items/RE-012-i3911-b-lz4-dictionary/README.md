# RE-012 · Issue #3911 · TCP write dictionary ownership

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c162a4ab1ecaa092dd566348d236dfde4fc0c585`. This study covers
the compressed arm of the writer FDE at `0x5ab5be0..0x5ab6cdc`.
Addresses are linked virtual addresses with exclusive ends.

## Where the writer owns the dictionary

The [earlier writer analysis](../RE-012-node115-chunk-write/replay.py)
identified both compressor calls. The old Rust wrapper supplied stack
arrays, skipped allocation for short literals and counted the prefix in
the block cursor. The following observations distinguish those choices.

* At `0x5ab5c58..0x5ab5c93` the checked product of length and 110 is
  divided by 100, increased by 24 and passed to calloc with count 1.
  The store at `0x5ab5c9c` writes the low 32 bits of length. The three
  words at rsp+0x398 hold buffer+4, quotient+20 and zero.
* The unsigned branch at `0x5ab5cd2` selects the wide arm for lengths
  at least 65535. Both arms call calloc before passing control to a
  compressor. The small allocation has 8192 bytes and the large one
  has 16384. There is no intervening short-literal bypass.
* Both store the returned pointer at rsp+0x140 and pass its address in
  r8, with the three-word sink in rcx. The calls at `0x5ab5d26` and
  `0x5ab5e3f` resolve to the [previously identified table drivers](../transport-lz4-compress-driver-115/README.md).
  Those lower addresses are referents only. Both arms reload the owner
  and select its corresponding allocation size before the common
  sdallocx at `0x5ab5e5a`. The success path adds four to the reported
  length at `0x5ab5e77` and may call realloc at `0x5ab5e92`.

[The Rust implementation](../../../src/net-utils/src/lz4.rs) models that
owner as a boxed zeroed 4096-element array. The block encoder now sees
only the space after the prefix. The wrapper retains the public u32
input bound. The exact original type and behavior beyond this bound
remain unknown. The existing TCP caller performs the shrink.

## Comparison and limitations

[Records](records.json) retain the complete poll hashes and the selected
indirect edges. Each array lists slot and destination, followed for Rust
by the resolved symbol and extent. The checker reads the dynamic
relocations in both ELFs. The two Rust compressors have distinct entries.
The compiler emitted separate deallocation calls and different argument
registers. Other edges, error paths, literals and unwind equivalence
remain open. The rebuilt poll has 4461 bytes against 4348. No masks,
aligned-byte count, replacement window or identity credit apply. The
registry's 3819-byte result is the archived chunk driver with different
features. This study leaves its evidence intact.

## Offline validation

From the repository root run `bash research/work-items/RE-012-i3911-b-lz4-dictionary/rebuild.sh`.
The MIT root-retention driver comes from the earlier chunk packet.
It links the current net-utils crate (edition 2024) with a 2021 driver,
rustc 1.95.0, release opt-level 3, ThinLTO, overflow checks and
tikv-jemallocator 0.6.0. Net-utils uses 24 codegen units and the final
driver uses one. The script starts with an empty Cargo home. Only Rust
tests run. No captured program or linked poll driver runs.

[Fixture generation](fixture.py) uses the archived deterministic Python
model and checks both input and reference digests against the earlier
public LZ4 comparison. All 182 cases compare the encoded bytes and
round-trip the result. Nonempty cases also exercise rejection with a
one-byte-short decode limit. The corpus includes 12/13 and 65534/65535.
[Static controls](../../../tests/test_transport_b_lz4_dictionary_115.py)
change the cutoff, branch, allocation arguments, extent, call
displacements and resolved slots. The only change to the original
compressor packet is its active source pin. Its oracle, measurements
and negative results are preserved.

## Previous transport controls

The net-utils change also affects the linked layout in the
[write sampling build](../RE-012-i3911-b-write-sampling/README.md).
For the exact registered link and its rebuild script use the base
commit above. This packet's script separately reruns that comparator
on the new link, including the referent and LSDA checks. It retains
the new comparison and Rust bytes under `work/`. All five extents
and qualified comparisons still pass. The mutex destructor now has
163 raw equal bytes versus 162 in the archived link. The existing
shard and its registered comparison stay pinned to the original build.
No additional sampling windows are claimed.
