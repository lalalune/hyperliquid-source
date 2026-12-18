# RE-010 · Decimal-scaling `w2` twin schedules in node #115

- Component ID: `l1-shared` (issue #3914)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim: two complete selected-function, relocation-qualified schedule matches
- Status: observations are the extracted extents, bytes, relocations and FDEs; Rust names and source shape are independently authored inference
- The captured node and rebuilt executables were read as data only. Neither was executed, and no public network or chain action was used.

## Question and result

Can one focused Linux Rust probe resolve the register, stack-frame and error-copy schedules shared by decimal-scaling `w2` twins `0x274b760` and `0x57c70c0`? Yes, at the selected-function binary-comparison level. The independently authored wrapper in `probe/wrapper/src/lib.rs` uses `scale_core(dec, 2, digits).map_err(...)?`, an eager fallback error and zero guard, and a final `NonZeroU64` conversion. With the profile below, its complete body is 297 bytes and matches each target FDE outside three relocation fields.

| Twin | Complete target FDE | Target body SHA-256 | Raw equal | Non-relocation equal | Result |
| --- | --- | --- | ---: | ---: | --- |
| `w2a` | `0x274b760..0x274b889` | `7fdd5cb9ef901c9af226c413f204031b2210960485691ccd0a4db65024dfc0d9` | 289/297 | 285/285 | relocation-qualified |
| `w2b` | `0x57c70c0..0x57c71e9` | `26f679d9972ec7a46142b227b77264718966c1859f06fc28f7d29191820ae425` | 288/297 | 285/285 | relocation-qualified |

The candidate body SHA-256 is `e3cace744163f7c35b573e20294b7859b00e9fea99de1783f64da7052bd1a835`; its symbol is `_ZN24l1_shared_decimal_w2_lib17decimal_scaler_w217h94b304f6694cc20cE`. Two independent temporary-target-dir builds produced identical bodies and metadata.

The schedule uses one saved `rbx` register and a `0xe0`-byte stack allocation. Successful-return stores precede the fallback drop; after that drop, scalar and vector error copies occur in the same order as the targets, the tag is written last, and success and error paths have separate epilogues. These are instruction-schedule observations, not recovery of unique original source.

## Exact relocation and GOT checks

Each four-byte field has addend `-4`. The first is numeric relocation kind 41 (`R_X86_64_GOTPCRELX`); both drop-call fields are kind 4 (`R_X86_64_PLT32`). `verify.py` checks the call opcodes and resolves every displacement from the actual bytes.

| Body offset | Meaning | `w2a` destination | `w2b` destination |
| ---: | --- | --- | --- |
| `+0x17` | scaler GOT call | `0x64e6468` | `0x64e6468` |
| `+0x47` | fallback drop call | `0x277e390` | `0x57e1600` |
| `+0xb4` | error-path drop call | `0x277e390` | `0x57e1600` |

The target scaler GOT slot `0x64e6468` is a `RELATIVE` relocation with addend `0x421e9d0`. The verifier independently checks that slot and addend, both exact 297-byte FDE extents, the candidate FDE, all three candidate relocation resolutions, and both target relocation destinations. The records also pin the FDE/CIE locations and target body hashes.

## Build and reproduction

The probe has only path dependencies and an offline lockfile. It uses `rustc 1.95.0 (59807616e 2026-04-14)`, edition 2021, release opt-level 3, no LTO, 16 codegen units and overflow checks. The verifier invokes:

```text
cargo +1.95.0 build --offline --locked --release
```

From the repository root:

```sh
python3 -B research/work-items/RE-010-node115-decimal-w2-schedules-identity/verify.py
python3 -B -m unittest tests.test_l1_shared_decimal_w2_schedules_identity_115 -v
(cd research/work-items/RE-010-node115-decimal-w2-schedules-identity && sha256sum -c MANIFEST.sha256)
```

The final replay output is retained in `offline.log`. No dependency fetch, target execution or rebuilt-executable execution is required.

## Negative controls and registration

The verifier rejects 864 controls: 288 target-twin controls and 576 candidate/twin controls. These comprise one-bit mutations at every non-relocation byte and removal of each differing relocation mask. The retained source-shape search also established that the earlier opt-level-2 fused candidate was only 293 bytes, while the opt-level-3 eager-guard candidate without the outer `?` was 305 bytes; neither is a complete match.

The two canonical registry windows are:

- `node115-i3914-l1-shared-decimal-scaler-w2a-274b760`
- `node115-i3914-l1-shared-decimal-scaler-w2b-57c70c0`

Both use the same 297-byte candidate body and their own target relocation records. The focused test checks their hashes, evidence pointers, complete extents and absence of overlaps. Aggregate credit is 594 compared bytes, 577 raw-equal bytes and 570/570 equal non-relocation bytes across two relocation-qualified windows. No acceptance gate is changed.

## Explicit limits

`Dec16`, `Err112`, its variants and `scale_core` are ABI/source-shape stand-ins. The concrete target error variants remain unknown. Both target drop-glue bodies remain unknown; only their call destinations and the surrounding schedule are validated. Caller ownership and complete unwind metadata remain unresolved. This packet does not claim original-source recovery, whole-`l1-shared` identity, a full node build or whole-node equivalence.
