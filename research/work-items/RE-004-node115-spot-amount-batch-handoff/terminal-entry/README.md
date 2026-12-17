# RE-004 #3908 — terminal quantities in a tag-4 journal entry

Assets, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6029f0f09a6241b4cb63a9655e665a2028d42fd3. Independent MIT Rust
in src/node115-spot-scalar-conversions/src/lib.rs.

## Reproduce

From repository root set
`d=research/work-items/RE-004-node115-spot-amount-batch-handoff/terminal-entry`.
Run `bash "$d/replay.sh"` and `bash "$d/controls.sh"`. Default linker,
Linux x86-64. Versions, lockfile, source and vector digests, FDEs,
sections and raw ranges in offline.log. Only the independent Rust ran.

## Evidence

Change types: non-ui
Proof of change: base returns a removal without building the terminal
entry. process_quantities now consumes the post-update view on success
and skips it for queue or error 212. Conversion errors preserve deletion.
Test results: 2598/2598 at each of opt 0 and 3, eleven Cargo tests.
Runtime logs: offline.log and controls.log.

ELF VAs, text offset VA minus 4096. The call at 0x2d31455 supplies the
signal word and key. 0x2d32b38 performs removal first. See quantity-removal
and tree-demotion for the result at +16 after tag 0 and side 1. Decoded
stack copies preserve all 104 bytes into argument two of 0x2d32c50.
The converter reads metadata at context +144. It loads timestamp +40,
stored context +84 and flags +34/+32/+33. See side-two-scalars for
the two scale tables and fixed-eight divisor. The second copy sequence
preserves the 120-byte view at entry +8. A 144-byte memcpy includes
the signal at +128. The caller writes key +152, clock +160 from
context +96 and account +172. 0x2d32d89 copies 712 bytes to the
vector before incrementing length. Both memcpy slots resolve via
0x64df508. The Rust projection leaves unmodeled bytes untouched.

## Implementation and comparison

The target-derived view_vectors.tsv from RE-004-node115-spot-twap-view-units
supplies 754 running-view inputs with pair below 4096. Cap pair count
at 4096, preserving the bounds predicate. Use each in both stores
with tag 200 and a saturated counter. Where both executed amounts are
positive, also start each one lower and add one via tag 418 (1090
cases verified by decoded accumulation). Combine sibling threshold
projection with the vector's exact asset string, binary64 bits and
stop outcomes. Check all 712 projected bytes including sentinel gaps.
1932 entries, 126 queued, 14 absent, 220 pair, 194 token and 112
scale stops per build. Flags include synthetic corruption inputs.
Using adjusted time as context clock diverges at fixture zero.

## Results and limitations

No masks, compiled placement, registration or gate. Only resolved
second stores, stable metadata, empty or singleton links, successful
allocation and cleanup. Excludes native string ownership, unused union
bytes, outer mutation, actual vector growth and unwind. Next validate
multi-row link probing from the running-view caller.
