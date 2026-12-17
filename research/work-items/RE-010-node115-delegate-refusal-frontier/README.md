# RE-010 #3919: delegate_or_undelegate front checks write nothing before they refuse

- Component ID: `exchange` (the ledger call `0x3c34fd0` that TokenDelegate `0x2c68bb0` and the validator
  registration wrapper `0x2c6bad0` reach through slot `0x64e7e70`), validating the landed `node115-staking` model
  `DelegationState::delegate_or_undelegate_at`
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit: `83b6521d44d4f8fb6ec54335a1ca8d0d9c35f1f1` (main when the table was derived)
- Claim status: observation for the table and the store census (target bytes interpreted; the ring searches and
  the history lookup stubbed by their contracts); unresolved items listed at the end
- Scope included: `0x3c34fd0` from its real entry in mode 2 (delegate) up to `0x3c355e1`, the first instruction
  after its last front check; the bodies of `0x4557ad0`, `0x4554cb0`, `0x4555050`, `0x3be6f50` and `0x35c1a40`
  for the store census. Excluded: everything from `0x3c355e1` on, the undelegate modes, and the inline tree
  searches beyond a null root.

This answers the question left by `RE-010-node115-validator-register-self-delegation` and
`RE-010-node115-token-delegate-lock-deadline`: which writes survive the refusals `0x95`, `0x9b` and `0x10c` of the
ledger call both user-admission paths reach.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-delegate-refusal-frontier/verify.py
(cd research/work-items/RE-010-node115-delegate-refusal-frontier && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml --test delegate_refusal_frontier
```

Ubuntu 24.04, Python 3.12.3 with `tools/x86_115.py`, rustc 1.95.0. `verify.py --write` regenerates `vectors.tsv`;
without it the derived table must match byte for byte. The binary is never executed.

## Evidence

Static checks in `verify.py`: exact FDE extents of `0x3c34fd0..0x3c35a0e` (547 instructions), `0x4557ad0..0x4557cbc`,
`0x4554cb0..0x4554e77`, `0x4555050..0x455524d`, `0x3be6f50..0x3be71fc` and `0x35c1a40..0x35c1c18`; 20 instruction
witnesses; the whole call census of `0x3c34fd0` (17 direct sites and four register-indirect `memcmp` calls, each
through a register loaded from the GLOB_DAT slot `0x64dfb50`); no `0x10b` immediate anywhere in `0x3c34fd0`.

Store census: no instruction of the five callees stores to memory outside its own stack frame, except `0x35c1a40`,
whose stores all go through `rax`, set once from `rdi` (its output in the caller's frame) at `0x35c1a46`. The three
ring searches are the binary searches `RE-009-quantities-map-entry-115` interprets as real code (`rax` 0 found,
1 missing, `rdx` the logical index); here they are stubbed by that contract.

The function is interpreted from its entry with `rdi` = output, `rsi` = staking state, `rdx` = the argument block
(`+0` mode 2, `+8` flag word, `+0x38` the validator). Every write to memory other than the stack and the output
record is logged; writes outside the stack and heap would halt. A positive control has a search stub write its ring
length and the log reports it. 15 scenarios (`vectors.tsv`):

| Step | Address | Result |
| --- | --- | --- |
| `[state+0x10]` is a ring unless its first word is `0x8000000000000000` | `0x3c3505b` | ring: search `0x4557ad0`, missing `0x95`; tree with a null root: `0x95` before any call |
| history lookup `0x3be6f50(state+0x48, [state+0x80])` | `0x3c35145` | null row: `0x9b` |
| mode word `== 2`, flag word bit 0 set | `0x3c35168`, `0x3c3517c` | the set bit skips only the profile check (`0x3c35189` rejoins at the `+0x288` lookup) |
| profile ring `[state+0xd0]` (0x70-byte rows) by `0x4554cb0` | `0x3c35448` | flag byte at row value `+0x50` equal to 1: `0x10c`; 2 passes; a missing row or an index past the length passes |
| runtime ring `[state+0x288]` (0x30-byte rows) by `0x4555050` | `0x3c35587` | missing or index past the length: `0x95`; any nonzero flag byte at row value `+0x18` (1 or `0x80`): `0x10c`, also with the no-lockup bit |
| all checks passed | `0x3c355e1` | no write yet |

Every refusal writes only bytes 0-1 of the output and nothing else: no state write precedes `0x95`, `0x9b` or `0x10c`.
With both flags set the profile check refuses first (only three calls are made).

Corruption controls, each changing the table (rows changed): active search result inverted at `0x3c35129` (14),
history null test inverted at `0x3c3514e` (13), no-lockup skip inverted at `0x3c3518a` (12), profile flag test
inverted at `0x3c3548d` (8), runtime missing test inverted at `0x3c3558f` (9), runtime flag test inverted at
`0x3c355d0` (8).

## Implementation and comparison

`src/node115-staking/tests/delegate_refusal_frontier.rs` replays the rows through the landed
`DelegationState::delegate_or_undelegate_at` (no model change). The model keeps both flags in one
`ValidatorDelegationInfo` entry that exists when the `+0x288` row does; a missing profile row, or an index past the
ring length, maps to `profile_disabled = false`. All nine refusal rows give the target's tag and leave the state
equal to its clone; the four rows that pass the front checks are not refused by them. The two rows with raw flag
bytes 2 and `0x80` are skipped: a Rust `bool` cannot hold them.

Not measured: compiled-code comparison, ABI or layout identity.

## Results and limitations

- 15/15 rows derived, 0 state writes before any refusal, 6/6 binary controls and the logger control detected;
  13/13 representable rows agree with the model. No gate is requested; all gates stay false.
- `0x10b` is not decided here: `0x3c34fd0` has no `0x10b` immediate, so it can only come from a callee's record,
  which the function checks after `0x4221510` (`0x3c35335`) and `0x4221f40` (`0x3c35955`). In mode 2 the call
  sites after `0x3c355e1` are `0x3900830` (`0x3c35640`, `rdi = state+0x230`) or `0x4556850` (`0x3c35655`,
  `rdi = state+0x228`), `0x4557ad0` (`0x3c357a1`), `0x4555050` (`0x3c357f0`), `0x3cc6990` (`0x3c35845`),
  `0x3cc6020` (`0x3c35855`) and the hybrid map entry `0x3cd7640` (`0x3c358ad`), which
  `RE-009-quantities-map-entry-115` shows can promote or demote the container, before `0x4221f40` (`0x3c35950`).
  Whether a `0x10b` refusal follows a write is therefore open.
- The `0x3be6f50` error paths call through slots `0x64df830 -> 0x1680c10` and `0x64df570 -> 0x16817e0`, whose
  bodies are not examined; no scenario reaches them.
- Next question: interpret `0x3c355e1..0x3c35950` with `0x3cd7640` run as real code to fix the write frontier of
  `0x10b`.
