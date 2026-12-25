# RE-004 #3908 — Bind both BBO arguments to the nested quote formatter

Assets, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 71139cab284783d01d26178280fbba0b519dd431. Offline static comparison.

## Reproduce

From repository root with work/ present

```sh
p=research/work-items/RE-004-node115-spot-quantity-event-replay
bash "$p/bbo-quote-references/run.sh" > work/bbo-replay
cmp work/bbo-replay "$p/bbo-quote-references/offline.log"
for i in converted-journal tag200-journal selected-display; do
    bash "$p/$i/run.sh" > "work/as26-$i"
    cmp "$p/$i/offline.log" "work/as26-$i"
done
cargo test --offline --locked --manifest-path src/node115-spot-scalar-conversions/Cargo.toml
```

Toolchain, source and object hashes, unmodified body hex, relocation
records and disassembly are in offline.log. rustc --edition=2024 -O
emits two ELF objects directly from the crate. No linking or node execution.

## Evidence

The catalogue entry node115-harness-rematch-01-44dbe80 describes a
Debug candidate with 1/3 references agreeing. The asset caller instead
takes the same function address at ELF VA 0x41c9e57 for both BBO
arguments, storing it at 0x41c9e5e and 0x41c9e6d. The earlier Rust
selected-display implementation passed f64 directly. BboQuote in
src/node115-spot-scalar-conversions/src/indexed.rs now holds a
reference and delegates through a nested default format operation.

## Implementation and comparison

One complete FDE [0x44dbe80,0x44dbeb6), 54 bytes. Two builds produced
identical objects. Raw equal 44/54 bytes, 42/42 outside actual 4-byte
RELA fields at decimal offsets 15, 34 and 45 (each addend -4).
One normalized-only body, zero raw-equal, zero unmatched in this sample.
All three referents agree.

* GOTPCREL +15 resolves through 0x64e0a78 to f64 Display at 0x1688740.
* PC32 +34 resolves to the two-byte default template c000 at 0x43b857.
* GOTPCREL +45 resolves through 0x64df6f0 to fmt::write at 0x1680500.

For function identity compare the actual object symbol to the two
node115-std catalogue labels and recheck each raw-equal target FDE
and digest. The object caller references the wrapper, the same write
symbol and the complete 64-byte outer template at 0x445f56.
Swapping a resolved slot, substituting the outer template and changing
the first load byte each failed its respective comparison.

## Results and limitations

All three adjacent replays reproduced and 22 crate tests passed.
Repository verification separately reported a digest mismatch for
src/evm-rpc/src/handlers.rs and catalogue-check reported stale
research/catalogue/components.json. Neither is changed here.

Suggest reviewing this candidate for the existing window, without
counting additional bytes. Original type name and ownership remain
unknown. No gate request. The subset caller is 542 bytes versus
1003 for the entire native formatter, with other arms omitted.
No caller identity or transitive libcore closure claimed. Next
resolve the nonselected dynamic arms before comparing the full caller.
