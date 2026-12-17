# RE-007 / #3916: reference-oracle floating boundary validation

Component: risk; worker risk-3916-a; lower-address slice only.
Target: Linux x86-64 Node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference baseline: `43be5aa8f9`. New test and verifier are independently authored MIT code.

## Bounded result

The previously uncompared FDE `0x366f900..0x366fbe4` (740 bytes, ELF VAs)
has an existing semantic model in `src/clearinghouse/src/reference_oracle.rs`.
This packet checks its decision boundaries against static instruction-derived
expectations. It does not reconstruct or compare that entire function.

3,024 cases cover four policy modes, 12 price pairs, nine threshold bit patterns,
and seven clock/duration pairs. The price pairs include missing and zero prices,
unsigned values across 2^53 and 2^63, and u64::MAX. Thresholds include NaN,
negative/positive infinity, both signed zeros, and the adjacent doubles around
the exactly representable deviation 0.25. Clock cases include -1 ns, equality
at five seconds, one nanosecond past it, and NaN/infinite/negative durations.
Both clean Rust 1.95.0 offline locked builds pass the same fixtures.

This expands boundary validation; **zero new matched windows, zero byte credit,
no denominator or acceptance-gate change**. The identity gate remains false.

## Observations and inference

`target.asm` preserves GNU objdump 2.42 output for the full FDE. `records.json`
pins its SHA-256, arithmetic instructions, literal bytes and all ten call sites.
The six direct calls must resolve to exact FDE starts. The four indirect calls
are resolved via R_X86_64_RELATIVE entries, rather than zero-filled on-disk GOT
slots: `0x64e8cc8 -> 0x4209430`, `0x64e8cc0 -> 0x4209a50`,
`0x64e0fc0 -> 0x162a290`, `0x64e4ea8 -> 0x4524e40`.

At `0x366fa60..0x366fad5`, unsigned min/max selection feeds the SSE2
punpckldq/subpd/addsd conversion using constants `0x451210` and `0x450170`.
The verifier models those operations and reads the -1.0 literal at `0x458dc8`.
MAXSD at `0x366fa7d` selects zero for a NaN threshold; UCOMISD/JBE at
`0x366facf/0x366fad3` rejects equality and unordered comparisons.
The target allows a zero current price into division (yielding infinity),
where the Rust helper returns None; both select the violation path in this test.
This is decision equivalence only, not helper-result equivalence.

The elapsed block clamps negative values and replaces positive infinity with
zero (`0x459010`). UCOMISD/JBE at `0x366fbae/0x366fbb2` requires a strictly
greater, ordered duration before the alert call. The test keeps timestamps in
a small representable domain; it does not establish the subtraction helper's
range, overflow or timestamp representation. Policy/type names and tracker
meaning come from the existing reconstruction and remain semantic inference.

## Reproduce and controls

```sh
python3 research/work-items/RE-007-node115-reference-oracle-boundaries/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml
(cd research/work-items/RE-007-node115-reference-oracle-boundaries && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, rustc 1.95.0, Linux x86-64. The verifier checks the authenticated
ELF and real `.eh_frame` extent, rejects changed instruction/constant pins and
a different valid-FDE callee, regenerates and checks the committed fixtures,
and runs two clean builds under ignored `work/risk-3916-a/`. It checks registry
overlaps without modifying the registry. Only reconstructed Rust is executed.
No normalized operands, target-derived code placement or relocation credit.

## Limitations and next question

Helpers, container lookup, initial tracker insertion, timestamp overflow,
exception metadata, side effects of the alert and whole-FDE bytes remain
uncompared. Existing tests separately cover initial tracker insertion.
Next: reconstruct the lookup/tracker ABI and timestamp helper before attempting
a relocation-qualified whole-FDE comparison.

Baseline `make verify` failed before these changes on an existing packet digest
for `../../../src/net-utils/src/channel.rs`; this packet does not repair or
claim success for that outside-slice failure. The later rerun passed after main advanced to `ea35af179f`. See `repository-checks.log` for repository
check results and `offline.log` for the two-build boundary evidence.
