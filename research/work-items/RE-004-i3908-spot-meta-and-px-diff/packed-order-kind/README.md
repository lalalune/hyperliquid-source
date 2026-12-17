# RE-004 #3908 · Native order-kind conversion

Assets, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c80739decc4227e7f87c89d088b0983f5df6a51e. Independent MIT Rust in
src/node115-assets/src/perp_grid.rs.

## Reproduce

From repository root with work/ present. Python 3.12, Capstone, binutils
and rustc 1.95.0 versions are in offline.log. Cargo uses the existing
locked offline graph. Only locally built code runs.

```sh
q=research/work-items/RE-004-i3908-spot-meta-and-px-diff/packed-order-kind
python3 -B "$q/check_kind.py" >work/kind.log
cmp work/kind.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: grid_quantities previously required a caller-supplied
optional price. convert_order_kind now implements the actual +9 branch.
For 10000, precision 7 and selector 4, kind 2 yields Plain(4) without
touching metadata. Kind 1 on that row reaches the precision failure.

Runtime logs: offline.log has every instruction of the 330-byte ELF FDE
0x25da0b0..0x25da1fa and resolves both indirect panic slots and location
records. See sibling perp-wire-grid/offline.log for caller 0x28949db.
RSI addresses the union, RDX the ID and RCX the metadata. The helper writes
success 0x1a2 at RDI, selector at +8 and 2 at +17 for plain. Its RCX spill
at +9 is incidental. Otherwise +8..+15 holds the exact quotient, +16 the
market byte and +17 the original discriminator. Failure writes 0x69 only.
The two panic sites become checked metadata errors. Names are inferred.

## Implementation and comparison

Test results: 12,128 comparisons per debug and release profile against
the static reciprocal, exponent-bit and div/rem transcription. Includes
both division widths, all seven precisions, out-of-domain discriminator
probes, namespace and row failures, zero and adjacent multiples. The log
records 330 digest negatives, five semantic mutations and 36 crate tests
per profile. Baseline make verify passed. Baseline make catalogue-check
reported stale shared README.md before edits.

## Results and limitations

Semantic fields only. No native padding, panic ABI, captured execution,
compiler identity, relocation match, registration or acceptance gate.
Next derive the price route and side from the enclosing order bytes.
