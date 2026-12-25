# RE-004 #3908 · Perpetual price average placement

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 22ab735b520da926c0c975091183863ec088e6a2. Static observations and
conditional placement of the existing b9 Rust update. No captured execution.

## Reproduce

From the repository root run
`bash research/work-items/RE-004-i3908-b9-price-band-and-average/average-placement/check.sh`.
This checks the parent manifest and builds the locked offline harness in
two target directories using rustc 1.95.0 with save-temps. The allocator
emits two cfg warnings. The comparison adapts the sibling side-band-placement
MIT reader to select by start, source offset and mangled prefix, checking
both builds against the frozen body and all ELF RELA records against the
parent ledger. result.log includes versions, hashes, instruction bytes
before placement and the complete placed and target images.

## Evidence and comparison

Direct calls at ELF VAs 0x447a639 and 0x447fa5e reach the full FDE
[0x4525f90,0x4526181). The conversion uses unsigned lanes and divides by
POW10 indexed by six minus the size byte. The ordered elapsed-time
comparison selects reset or accumulation. The Rust sum uses mul_add and
the count saturates. Resolve S+A-P using only other FDEs as witnesses.
The related routine at 0x38b7320 supplies time conversion constants,
elapsed and multiply-add slots. The latter resolves through 0x63f0210
to a mutable slot initially pointing to 0x63f06a0. Its selector stores
back to that slot and references both scalar fused instructions and a
third routine at 0x63f0230. The table from 0x4527932 matches all seven
compiled doubles at 0x7bb520. Both location records match the relocated
perp_meta path and compiler line and column fields.

## Results and limitations

441/497 raw bytes become 497/497 with zero masks. All 497 one-byte
mutations, 14 displaced destinations and 56 table mutations reject.
Upgrade candidate node115-fp-i3908-b9-assets-4525f90 only. No new extent
or gate. Helper labels are inferred. The elapsed stub, runtime dispatch
choice, fallback arithmetic, panic implementations and whole link remain
open. Next compare the signed duration helper at 0x162a290.
Baseline make doctor and make verify passed. Baseline make catalogue-check
reported stale research/catalogue/byte-coverage.json before packet creation.
