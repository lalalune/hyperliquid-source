# RE-010 #3920 · Which clearinghouse does admission return?

DEX registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3389c34ef7a70d82f39b22b1bdf61c25495a9b07.
src/node115-hip3-disabled-record/comparison/admission_row.rs
extends [the asset projection](../resume-pair/) with row validation.

## Reproduce

At repository root, fresh work names, parent offline dependencies.
Only compiled Rust runs. Versions, inputs and flags are in [offline.log](offline.log).

~~~sh
q=research/work-items/RE-010-node115-exchange-halt/admission-row
for i in A B; do
  python3 -B "$q/check.py" resume-admit-$i >work/admit-$i.log || exit 1
  cmp "$q/offline.log" work/admit-$i.log || exit 1
  for f in admit.json admit.hex; do cmp "$q/$f" "work/resume-admit-$i/$f" || exit 1; done
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-hip3-disabled-record/Cargo.toml
~~~

## Evidence

Both calls at ELF VAs 0x2c4790a and 0x2c485e7 enter the FDE
[0x2c66560,0x2c6672e), file offsets VA minus 0x1000.
At 0x2c66619 R12 saves the row before the metadata call.
The success store at 0x2c6663e forwards that row even when
its PDI is zero in position one. The second caller loads the
returned address and compares +0x50 with R12 at 0x2c48604.
The unequal edge sets R13W to 0xf8. Comparing against the row
index instead would change which names pass.

The static oracle enters at 0x2c47902 with the result slot, owner
and coin descriptor supplied. For successful lookups it enters
0x2c485d7 twice with one name reference and expected PDI zero or
one. The mismatched expectation is a synthetic control. This skips
the intervening allocation and permission logic. The first 108
bytes of each joined record contain the tag, row index, PDI, two
recheck outcomes and missing-name bytes. Pointers become indices
only after confirming row identity. The remaining 155 bytes are
the existing independent post-admission observation.

## Implementation and comparison

Previously only the numeric projection was compared. Passing a
reference to the borrowed list entry lets rustc promote that argument
to the coin descriptor pointer. The source signature is a hypothesis.
The direct single-reference trial promoted the string fields instead
and emitted 470 bytes. Both final builds retain the prior resolver
compiler bytes and agree on the new [compiler hex](admit.hex) and
[placement record](admit.json). Propose one first-party registration,
450/462 raw and 462/462 placed. No masks. PLT32 at +0x7f binds
the rust-core searcher 0x43cd290. GOTPCREL at +0xa9 and +0xce
bind the verified row and metadata slots 0x64e6a68 and 0x64e69b8.
All three subtract the operand VA plus four. The local 518-byte
searcher still differs from 754. No dependency credit requested.

All 848 cases agree, including 384 successes with two PDI checks each
and 204 owned misses. Six placement or code mutations fail identity.
Lowering the byte limit changes 72 cases and reversing the PDI branch
changes 384. Three crate tests passed. Parent equality, allocation,
copy, removal and stake hooks remain. No gate requested. Next connect
the row to the +0x468 check through the permission selector table.
