# RE-007 #3916 position merge at 0x448b9d0

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5c03735e278e53d954361ab5686127631f058399` had a fill projection in
`src/node115-position-transition` but no pair merge. New independent MIT
Rust in `src/merge.rs` in that crate covers the arithmetic and stores.

## Reproduce

From repository root run
`bash research/work-items/RE-007-position-update-115/position-merge-448b9d0/replay.sh`.
See [offline.log](offline.log) for tool versions, hashes, static ELF records,
full disassembly, both Cargo profiles and the expected failing mutant.
Only reconstructed Rust runs. The existing Cargo.lock and dependencies stand.

## Evidence

ELF VAs, half-open. FDE [0x448b9d0,0x448bc2c) spans 604 bytes including
six overflow paths after the return. The .text E8 scan yielded one candidate,
confirmed in the caller FDE at 0x4206208. RDI is rsp+0x128, RDX is
rsp+0x168 via R12. RSI and ECX do not feed this arithmetic. The caller
supplies a non-sentinel source after testing its first dword against 2.
No completeness claim for other indirect edges.

* 0x448b9de copies the first 16 bytes only for zero prior size. The final
  eight bytes of the 64-byte destination are untouched.
* 0x448b9ed..0x448ba35 adds unsigned values (+48), unsigned magnitudes
  of signed sizes (+16), then signed sizes. Carry and signed overflow take
  separate saturating paths. NEG/CMOVS retains magnitude 2^63 for INT64_MIN.
* 0x448ba35..0x448ba89 skips division for gross greater than value or
  unsigned gross minus one at least value (including gross zero).
  Otherwise unsigned DIV truncates before MUL by the absolute net size.
  MUL overflow or product above 0x7ffffffffffffffe selects zero. The
  quotient is also zero when gross exceeds value, allowing checked_div.
* 0x448ba8d..0x448bad5 adds three signed words independently. Their
  business names remain unknown. The six report calls share slot 0x64e4ea8
  relocated to 0x4524e40. The log decodes four location records from
  .data.rel.ro. The hook records overflow order assuming normal returns.

## Implementation and comparison

8 tests pass in each of debug and release. Three new tests include a
9^4 grid against widened integer arithmetic, layout and divide-order
checks and all six reports in one merge. A changed target immediate fails
the body digest. Relaxing the Rust bound to include i64::MAX fails the
grid, with the first counterexample retained. This is static validation,
with no captured execution or compiled identity measurement, no masks,
registration or gate request. Reporter internals, caller writeback,
storage and counter changes remain separate. Next trace 0x420620d..0x420626f.
