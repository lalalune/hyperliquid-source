# RE-010 #3914: node #115 decimal `w2` twins — static partial

- **Component:** `l1-shared`, issue #3914, identity gate only; no gate changes.
- **Target:** Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Base revision:** `2217bad3da199f0e3839a2fae10514702cea0b3a`.
- **Question:** can independent Rust reproduce the two unchecked 297-byte decimal-scaling
  wrappers `0x274b760` and `0x57c70c0`?
- **Claim:** partial, unregistered. Neither the captured nor rebuilt ELF is executed.

## Result

The probe builds twice offline with Rust `1.95.0 (59807616e 2026-04-14)`, opt-level 2,
no LTO, 16 codegen units and overflow checks. It has no crates.io dependencies.
Its `w2` body is 293 bytes, SHA-256
`c66e8417b5b87819d289368e87c5065cad6b9ce8c591ba95946a2de5fc376d0e`, against 297 bytes
for each target FDE. `extent_match` and `relocation_qualified` are both false. Only 16 of
293 same-offset bytes equal `w2a`; this diagnostic is not an aligned comparison and earns
no coverage. No `research/byte-windows` entry or implementation change is made.

The independently authored source shape is:

```rust
scale_core(dec, 2, digits)
    .map_err(|_| Err112::V173)
    .and_then(|v| NonZeroU64::new(v)
        .ok_or(Err112::V173)
        .map(NonZeroU64::get))
```

The error type and scaler are ABI stand-ins. The 112-byte, 16-byte-aligned result layout
comes from the matched `w1` packet `RE-010-node115-l1-shared-wrappers-identity`.
Thirty-four enum variants and a second drop consumer keep automatic drop glue out of line.
They do not recover the real error variants or drop behavior.

## Binary observations

Coordinates below are ELF virtual addresses; displacement offsets are relative to each FDE.

| Twin | Complete FDE | Target body SHA-256 | Scaler GOT destination | Two direct drop destinations |
| --- | --- | --- | --- | --- |
| `w2a` | `0x274b760..0x274b889` | `7fdd5cb9ef901c9af226c413f204031b2210960485691ccd0a4db65024dfc0d9` | `0x64e6468` | `0x277e390` |
| `w2b` | `0x57c70c0..0x57c71e9` | `26f679d9972ec7a46142b227b77264718966c1859f06fc28f7d29191820ae425` | `0x64e6468` | `0x57e1600` |

The twins have 287/297 raw-equal byte positions and equal in **285/285 non-relocation bytes**; two differing-field bytes coincide by chance. Exactly three four-byte fields vary:
`+0x17` (GOT scaler call), `+0x47` and `+0xb4` (direct drop calls). The verifier checks all
three destinations and opcodes in both bodies. The twins therefore have distinct drop-glue
instances, not one shared destination.

The candidate has a GOT scaler field at `+0x19` and direct drop fields at `+0x40` and
`+0xaa`; both direct calls resolve to its automatic `Err112` drop glue. These fields are
checked on both deterministic builds. The candidate uses an `r14+rbx` prologue and a
`0xe8`-byte stack allocation, while each target uses only `rbx` and `0xe0`. Its successful
value is retained across the fallback drop; the target writes the successful return before
that drop. The error-copy schedule also differs. These are unresolved code-generation
residuals, not normalization masks.

## Inferences and rejected alternatives

The target shape is consistent with eager `NonZeroU64::ok_or`, conversion of scaler errors
to tag `0xad`, and mapping the nonzero value inside the same `and_then` closure. A separate
final `.map(NonZeroU64::get)` creates an extra 112-byte temporary. An 8-byte-aligned error
stand-in changes the established copy behavior and was rejected. Opt-level 3 does not close
the extent residual. These experiments constrain the source/build shape but do not establish
the original source text.

## Verification and controls

```sh
python3 -B research/work-items/RE-010-node115-decimal-w2-partial/verify.py
python3 -B -m unittest tests.test_l1_shared_decimal_w2_partial_115 -v
```

`verify.py` authenticates the target digest and complete FDEs, builds twice, checks target
and candidate relocation destinations, and requires the extent mismatch so an unexpected
match cannot be credited without review. It exhaustively rejects 285 one-byte corruptions
outside the twin relocation fields and rejects removal of each differing relocation mask
(288 controls total). `offline.log` retains the final replay and opt-level-3 negative control.
`records.json` separates observations from the unregistered diagnostic comparison.

## Limitations and next step

The 293-byte candidate is not byte-equivalent, and no behavior claim is added beyond the
existing `l1-shared-amount-wrappers-115` packet. Real error variants, the two drop-glue
bodies, unwind records and caller ownership remain open. Next, reproduce the target's
single-callee-saved-register success schedule with the validated error layout, then require
complete 297-byte relocation-qualified matches separately for both twins before registration.
