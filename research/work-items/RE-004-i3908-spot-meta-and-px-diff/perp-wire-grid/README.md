# RE-004 #3908 · Perpetual wire quantities in all three order rows

Assets, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5156209d1c0706f2192fb8a041c65f18a2e1902c. MIT. Static target inspection
only. The executable fixtures are independent Rust.

## Reproduce

From the root with work/ present and rustc 1.95.0

```sh
D=research/work-items/RE-004-i3908-spot-meta-and-px-diff/perp-wire-grid
python3 -B "$D/check.py" >work/check-grid.log
cmp work/check-grid.log "$D/offline.log"
cargo test --locked --offline --manifest-path src/node115-assets/Cargo.toml
(cd "$D" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui
Runtime logs: offline.log includes full VA disassembly, tool versions, two
builds, compiler hex and a single JSON body record. tests.log shortens
the checkout path. Test results: 26 asset tests passed. Proof of change:
the crate previously converted metadata prices to floating point but
lacked this exact wire-to-grid entry. src/node115-assets/src/perp_grid.rs
now exposes scalar conversion and the ordered limit, size, trigger checks.

See also RE-010-node115-exchange-perp-orders for surrounding admission.
At 0x28946d4 and 0x28946d8 the inputs are +16 and +24. After the PDI,
index and precision checks, 0x2894866 reads +29 from the 32-byte row.
The bit tests and products from 0x2894874 and 0x28948ef select powers
of ten for d+2 and 8-d respectively. Both division widths reject
remainders. Only price rejects zero quotient here. 0x289490f writes
0x69 before size can fail at 0x2894964 with 0x6a. The first ten order
bytes feed 0x25da0b0 at 0x28949db. Kind 2 at +9 bypasses price lookup.
For other valid kinds the helper divides the first word, preserving +8
and +9 on success. At 0x517a98e and 0x517ba7e the other rows branch
around a scalar call to 0x593d920 for kind 2. The API models presence
only and assumes a resolved ID and a valid kind.

## Comparison and limits

The existing MIT E1 main.rs rebuilt with driver.rs retains its function
pointer. An exploratory driver omitting that retention measured 266 vs
272 bytes. The retained build at [0x593d920,0x593da30) agrees after
placing four object relocations, no other masks. Panic locations differ
by source and panic internals are excluded. Each single low-bit corruption
of the 272 placed bytes fails equality. Keep existing first-party credit
only. No new registration or gate. The three caller FDEs and 0x25da0b0
are evidence context, without compiler identity claims here.

13,411 cases compare the integrated scalar path against that compiled
reference and the ordered grid result against factors from the disassembly.
They include 1,273 metadata traps represented as errors, every precision
byte, invalid indices and PDI, adjacent multiples across 32-bit and u64
edges, zero size and competing errors. Tests use synthetic rows. No claim
about row construction, error payload padding or later account checks.
Next connect aligned triggers to the market price and notional operands.
