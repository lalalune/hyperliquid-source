# RE-010 / #3919: Three lower-half action callees and their open helper closure

Component: exchange. Target: Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference/source baseline: `9b586d10f9`. Addresses are ELF virtual addresses.
This is static closure evidence, not a reconstructed or compared function.

## Findings

The earlier lower-closure packet identified three action callees as leads.
This packet completely decodes their real FDEs and resolves every call:

| FDE | Bytes | Pinned caller | Sites | Calls in body |
| --- | ---: | --- | ---: | ---: |
| `0x2c3cb80` | 944 | `0x2c3a010` | 3 | 14 |
| `0x2c3cf30` | 936 | `0x2c3c2b0` | 3 | 14 |
| `0x2c3d2e0` | 946 | `0x2c6bbf0` | 2 | 16 |

The first two have identical ordered call destinations, including cleanup and
panic paths. Their only non-PLT callees without an exact registered comparison
are `0x23ea310` and `0x2419810`. Both wrappers call those in that order. The
remaining destinations have rust-core dependency registrations. Registrations
are a baseline snapshot, not independent validation of those helper matches.

The third wrapper is different. Its GOT calls resolve to risk functions
`0x3bf4fa0`, `0x3bf4b00`, and `0x3bf61d0`; it directly calls risk `0x3bfa910`.
Its call through GOT `0x64e6ad0` reaches action-dispatch `0x3fbb2a0`.
The two non-PLT callees without exact registrations are `0x421dc00` and
`0x421b2e0`. These upper-half dependencies are recorded as call destinations
only; their reconstruction belongs outside this worker's slice.

All three load a u64 at state offset `+0x58`, increment with wrap detection
and select `u64::MAX` on overflow. Before ordinary return they reload that
field and use `cmp 1; adc -1` to implement saturating subtraction by one.
This is **not an unconditional restoration of the original value**: intervening
calls can mutate the field, and a starting maximum becomes maximum minus one
if the field remains unchanged. The bytes and instruction addresses of both
sequences are pinned separately from the whole-body hashes. Calling this a
nesting counter is an inference; its source name and unwind invariants are unknown.

In the first two wrappers, the value reached through input offset `+0xa8` is
split with division/remainder by 10,000. The quotient selects a 512-byte row
from state `+0x3ac8` with a bound at `+0x3ad0`; the remainder selects a 288-byte
entry from the row's vector. On one result branch, the same input is converted
as follows: below 10,000 it passes through; from 10,000 through 99,899,999 it
adds 100,000; otherwise the u32 output is `0xffffffff`. These are observed
constants and branches, not recovered domain names or a complete ABI.

## Evidence and reproduction

`records.json` preserves full body hashes, eight caller instruction byte strings,
all 44 call instruction byte strings, GOT slots and their relative-relocation
values, exact destination FDE extents, and baseline registration identities.
`disassembly.txt` retains the complete Capstone 5.0.7 decoding of all 2,826 bytes.
No normalization, operand placement, new window or gate change occurs.

```sh
python3 research/work-items/RE-010-i3919-exchange-action-callee-closure/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/exchange/Cargo.toml
(cd research/work-items/RE-010-i3919-exchange-action-callee-closure && sha256sum -c MANIFEST.sha256)
```

The verifier authenticates the target, rechecks actual FDE bounds, rejects
comparison overlap at the frozen baseline, and checks all call destinations.
Each of the four bytes of all 44 call operands is corrupted separately; each
change must alter the decoded destination without relying on a body hash.
All eight caller sites are also redirected to another valid audited FDE and detected.
Each byte of all six counter sequences is corrupted and rejected by the same
anchor check used for the real bodies. `offline.log` also includes a replay of
the existing independently authored per-user rate-check probe: two clean Rust
1.95.0 offline/locked builds, byte and symbol controls, and pinned call sites.
That replay adds no comparison credit and does not implement these wrappers.
Captured code is never executed.

## Limits and next step

Ownership is inherited from the earlier action caller evidence, not newly proved
from source Locations. No complete source reconstruction, data/vtable closure,
whole-component denominator, or identity acceptance is claimed. Calls resolving
to real FDEs do not prove semantic compatibility with any proposed Rust helper.
Next: establish the argument and return layouts of `0x23ea310` and `0x2419810`
before implementing the first two wrappers. Keep the third wrapper separate.

Change types: non-ui.
Proof of change: the three unresolved leads now have complete call inventories,
GOT resolution, pinned counter semantics and a four-function helper gap list.
Runtime logs: `offline.log` and `checks.log` contain offline validation only.
Test results: see those logs. Baseline `make verify` failed on an unrelated
`RE-001-i11358-w21-startup-metadata-gate/mutation-output.txt.gz` manifest mismatch;
this packet does not rewrite that historical evidence.

Validation details: 241 exchange Rust tests pass; the two focused closure tests
pass after `make fde-index` supplies their ignored prerequisite. `make reproduce`
passes. `make catalogue-check` reports a stale baseline byte-coverage catalogue.
The full `make test` was stopped after file 40 of 3,443 and is incomplete.
