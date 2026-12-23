# RE-004 #3908 · Resolve the side-dependent spot band

Assets, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `60e77fd72e82e1eea95781287d6815c6468a17f6`. Static observation and
conditional placement of the existing MIT b9 Rust caller.

## Reproduce

From the root on Linux x86-64, run
`bash research/work-items/RE-004-i3908-b9-price-band-and-average/side-band-placement/check.sh`.
The parent manifest checks the original Rust, lockfile and comparison.
Two target directories retain the offline locked ThinLTO builds with
rustc 1.95.0 and save-temps. Only compiler output and the ELF are read.
See result.log for versions, hashes, bytes, relocation ledger and controls.
The vendored allocator emits two cfg warnings. The symbol hash suffix
differs from the historical record, so select by unique mangled prefix,
function extent and exact object body hash.

## Evidence

The complete ELF VA FDE [0x3c0fe80,0x3c0fffb) bypasses on nonzero quote
or missing base. The deque branch at 0x3c0ff40 and the tree search
converge on membership. At 0x3c0ff69 the reference call passes metadata
at +16 and the base key. After unsigned conversion, division and addition
of -1, the side flag controls the sign XOR. The ordered comparison at
0x3c0ffd2 admits equality to 0.2 and rejects unordered results.

The register-pair lookup in RE-004-first-spot-115 supplies the direct
search destination. RE-004-i3908-assets-rebuild-price-lookup supplies the
fallback slot resolving to 0x3c49360. A separate spot gate supplies the
590:25 panic record, bounds slot and conversion constants. Independent
XOR and load sites select the sign bits and 0.2 by compiler literal bytes.
Each witness is decoded from its enclosing FDE. No displacement is learned
from the compared function. Apply S+A-P only at instruction-backed RELA
fields after checking all nine offsets, types and addends.

## Results and limitations

Both builds reproduce 344/379 raw bytes before placement, then 379/379
with zero masks. All 379 single-byte changes and nine +8 destination
changes fail equality. Upgrade candidate node115-fp-i3908-b9-assets-3c0fe80
(+35 raw, no new extent). This proves the caller under observed layout.
The b9 reference stub does not implement the fallback. No runtime, final
link or full gate claim. Next connect that precision fallback to a Rust
side-band test with actual metadata and zero-denominator controls.
