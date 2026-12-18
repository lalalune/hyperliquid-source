# RE-008 #3928 · direct retirement collector calls at 0x3d6c410

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base def114e978adc02df0d29cac994c5baefd38d1a0. Static analysis only.

## Question and prior result

Can the history-advance collector call the real B-tree iterator at both
sites and reproduce both bodies together? The MIT packet
RE-008-i3928-staking-rebuild-expiry-collector placed the 893-byte caller
through an extra five-byte jump. Here probe.rs adapts that filter and
allocator, bridge.rs uses the generic iterator from the staking unit-expiry
and profile-signers probes, and two reserve users keep reserve shared.
The 16-unit build produced a 520-byte iterator against 552. Four units
and a ThinLTO import limit of 50 reproduce the collector, iterator and
reserve with direct edges. These are compiler settings for the experiment.
The original crate graph remains unknown.

## Reproduce

From the repository root with Python 3, pyelftools and rustc 1.95.0
(59807616e), run the following offline. Only the independent bounds
program executes. The build uses std and the sysroot, no Cargo dependencies.
The shared comparator is RE-008-staking-reward-rows-3dce3c0/census.py.

~~~sh
p=research/work-items/RE-008-staking-retired-signers-3d6c410
elf=artifacts/node/115/hl-node
sha256sum "$elf"
objdump -d -Mintel --start-address=0x3c3f780 --stop-address=0x3c3fdb2 "$elf"
objdump -d -Mintel --start-address=0x3d6c410 --stop-address=0x3d6c78d "$elf"
objdump -d -Mintel --start-address=0x37c3db0 --stop-address=0x37c3fd8 "$elf"
python3 -B "$p/census.py" >work/retired-signers.log
cmp "$p/offline.log" work/retired-signers.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_node115_staking_identity_batch_22.py
~~~

## Evidence

ELF VAs, ends excluded. The call at 0x3c3fdad (e8 5e c6 12 00)
in the 0x3c3f780 history update passes an iterator at rsp+0xf0 with
the threshold pointer at +72. The FDE [0x3d6c410,0x3d6c78d) has two
tree steps at 0x3d6c493 and 0x3d6c633. The alternative path traverses
two spans of 56-byte rows. Unsigned strict comparisons at 0x3d6c4a7,
0x3d6c4f9, 0x3d6c64c and 0x3d6c67f select 20-byte keys. Interpreting
the keys as retiring signers and the first value word as a history stamp
follows the staking retirement-expiry packet. Equality keeps the signer
out of the removal vector. The owner payload is opaque to this filter.

census.json records the two compiler commands, section bytes, hashes,
FDEs, exception data, relocations and destinations. bodies.bin is the
unplaced post-ThinLTO STT_FUNC. One new rust-alloc specialization,
866/893 raw positions, 893/893 after placement. Only four-byte RELA
operands with addend -4 are placed. PLT32 at offsets 132 and 548
resolves directly to the same Iter::next, 729 to reserve at 0x43bd910,
889 to _Unwind_Resume at 0x63f0a50. GOTPCREL at 304, 845 and 881
resolves to 0x64df480, 0x64df498 and 0x64df4a0. CFI and LSDA match
after resolving frame links, personality and padding. No other equal-length
FDE matches outside these fields.

The same build places [0x37c3db0,0x37c3fd8) and the 142-byte reserve.
Both tree panic Locations match including the referenced navigate.rs
path and line/column pairs 534/47 and 161/36. Both helpers were already
registered and receive no additional credit. The 0x43bd550 grow helper
remains 349 versus 233 bytes in this build. Allocator, panic and unwind
implementations, the full history caller, linked layout, other data,
vtables and the component denominator remain outside this result.

## Controls

Two builds agree. The replay rejects every single-byte low-bit mutation
of the collector, each shifted destination, a shifted start, truncation
and extension. Changing strict to inclusive expiry changes four non-field
bytes at offsets 151, 233, 572 and 623 with identical relocations.
540 independent Rust cases exercise empty, wrapped, split-tree, growth,
equal-stamp, zero and u64::MAX boundaries. These check the candidate only.
No gate change. Next resolve the allocator growth specialization.
