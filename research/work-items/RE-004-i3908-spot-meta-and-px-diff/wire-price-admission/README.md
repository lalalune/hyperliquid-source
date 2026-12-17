# RE-004 #3908 · From native order to perpetual price decision

Assets, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8df62d54ff86973248156e23140f8af45ca64130. Independent MIT Rust in
src/node115-assets/src/perp_admission.rs and perp_admission/wire.rs.

## Reproduce

From the repository root with work/ present. Python 3.12, Capstone, binutils
and rustc 1.95.0 versions are logged. Builds use locked offline Cargo with
a temporary target directory. Only the reconstruction runs.

```sh
q=research/work-items/RE-004-i3908-spot-meta-and-px-diff/wire-price-admission
python3 -B "$q/prove.py" >work/wire-price.log
cmp work/wire-price.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Proof of change: admit_order_prices accepted zero lots under assumed
authorization and let callers set the market route independently. The new
admit_wire_prices consumes the native row, rejects non-reducing zero lots
and derives the route. With trigger and limit 100000, table 1 and 46000000
lots the market buy rejects at 0x6c while the sell passes.

Runtime logs: offline.log pins the complete ELF FDE 0x28946b0..0x2894f94,
prints selected instructions and resolves both owner predicates. See
perp-wire-grid for the full caller, packed-order-kind for the conversion,
tier-admission and perp-band-admission for downstream arithmetic. The order
base is R15. The helper at 0x421a3c0 compares eight 16+4 byte pairs distinct
from 0x421a520. Its hits require +54 before either grid division. Converted
lots reach R8 and +54 reaches R9B at 0x2753840. Its zero branch precedes
the assumed-success account path. +36 equals one and all-zero +37..52
produces 0x84. +53 XOR one reaches EDX only for the market shift when
converted +16 equals one. Buy and reduce-only names are inferred. The
external ID is resolved separately. No key material from runtime is used.

## Implementation and comparison

Test results: 3,362 cases plus 36 crate tests per profile. The static
witnesses test all seven precisions, rejection priority, every client ID
byte, both key sets and 320 near misses. For table 1 the effective cap is
5e12 on triggers. With limit 80000 the sell adjustment takes 90000 to
90001. Adjacent lots at floor(5e12/90001) distinguish the extra tick.
A first negative check expecting a change from toggling 0 versus 1 at +9
failed with zero differences. Both are triggers and that distinction
survives only in OrderKind. The replay retains this invariant and tests
forcing +9 to zero including plain rows (1405 changes), plus six other
corruptions. make catalogue-check passed on this base.

## Results and limitations

Valid decoded booleans and selectors, resolved metadata, authenticated
account, no halt or capacity failure, default binary64. This returns
quantities or typed price errors. No account mutation, complete native
output, rustc byte identity, registration or acceptance gate. Next bind the
resolved external ID to the row and check alternate caller layouts.
