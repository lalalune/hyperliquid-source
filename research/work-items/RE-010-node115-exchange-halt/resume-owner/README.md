# RE-010 #3920 · Exchange owner and HIP-3 lookup boundaries

DEX registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 22e4203a9731162feacba51159415b814d96e0da. The comparison fragments
resume_owner.rs and resume_lookup.rs under src/node115-hip3-disabled-record/comparison
split the slice resolver into an exchange method projection and two external
Rust calls. The synthetic error reserves constrain layout only.

## Reproduce

From the root with fresh work names. The replay first rebuilds the previous
[scenario](../resume-resolve/) unchanged, including the negative comparison.
Then it reuses the caller and its fixtures with the new resolver. Same locked
crate and rustc flags as before, no new dependencies. Only local Rust runs.

~~~sh
q=research/work-items/RE-010-node115-exchange-halt/resume-owner
for i in A B; do
  python3 -B "$q/check.py" resume-owner-$i >work/owner-$i.log || exit 1
  cmp "$q/offline.log" work/owner-$i.log || exit 1
  for f in bodies.json named_row.hex named_asset.hex resolve_owned_asset.hex; do
    cmp "$q/$f" "work/resume-owner-$i/$f" || exit 1
  done
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-hip3-disabled-record/Cargo.toml
~~~

## Evidence

Static x86 interpretation enters from 0x2c48f6e. At 0x2c4faf0 the coin
length comes from RDX+16, the row vector from RSI+0x7c0. After the
scanner, calls at 0x2c4fb97 and 0x2c4fbb9 use slots 0x64e6a68 and
0x64e69b8. Both test success 0x1a2. An initial sparse enum starting
at 0x68 passed behavioral cases but compiled with success 0x67.
The replay now checks both comparisons and the asset success store.
The upper and lower reserved variants and 112-byte extent are ABI
constraints, without inferred meanings for other tags.

[Offline log](offline.log) includes FDEs, target bytes, tool versions,
case hashes and four behavioral mutations. Two builds agree on all
832 cases through resume, including error ownership and duplicate keys.
Three crate tests passed. [Bodies](bodies.json) records compiler sections
and relocation offsets. The existing 0x446af70 row window reproduces
220/254 raw and 254/254 after nine explicit PC-relative placements
without masks. Each single displacement mutation breaks equality.
This is a repeat in the joined build. The RE-001 L1Err drop boundary
is opaque. Placement assumes the observed destinations, leaving drop,
unwind, panic data and vtable identity open.

## Limits

The resolver improved from 691 to 425 bytes against 467, with an inlined
search and different error copies. Metadata lookup emits 291 against 284
with different allocation calls. Neither has an aligned score. No new
registration or gate. Next test metadata arithmetic failure order,
especially empty vectors and early returns near usize overflow.
