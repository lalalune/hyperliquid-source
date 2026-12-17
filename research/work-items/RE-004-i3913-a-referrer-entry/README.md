# RE-004 · Issue #3913 · Borrowed referrer writer

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 9819f793e9. Lower fees FDE 0x2739c90..0x2739fb6.
Uncredited comparison. No window or gate change.

## Observations

The writer selects a six-field map or array. The named path writes
cumVlm, cumRewardedFeesSinceReferred, cumFeesRewardedToReferrer,
timeJoined and user. A separate function at 0x2830320 handles tokenToState.
The first three loads use the same floating-point formatter via the GOT
at 0x64e5bd8. Its target at 0x44a61d0 references the ten-place format
template at 0x459898, scans trailing ASCII zeros, stops at the suffix
`.0` and replaces `-0.0` with `0.0`. The fee crate implements this
conversion and the observed field order. The address path supplies
the newtype name Address. The time field uses the unsigned writer.

The Rust harness specializes a borrowed serializer with separate amount,
address and token types. The token key, container internals, address
format and time unit are provisional. The additional entry points exercise
shared serializer implementations to reproduce out-of-line calls. The
caller alone cannot establish the container or address representation.

## Comparison

Two clean builds produced the same unmodified 806-byte STT_FUNC. Of 806
bytes, 701 agree directly and all 698 outside 27 relocation fields agree.
records.json retains all differing offsets, compiler field kinds, addends,
target destinations and dependency hashes. No operand was placed. Only
one lower FDE matched that instruction pattern. Six compiler literal
objects match at their respective destinations. Both GOT loads resolve
through RELATIVE relocations. The unwind PLT slot names _Unwind_Resume.

The helper sizes below prevent claiming a fully bound serializer.
In particular the address and token implementations need further work.
The verifier checks the compiler sizes on a live build and the native
extents and hashes on every replay.

| Dependency | Compiler bytes | Node bytes |
|---|---:|---:|
| map length | 299 | 713 |
| array length | 299 | 713 |
| string | 404 | 1184 |
| unsigned | 738 | 658 |
| Address newtype | 1452 | 219 |
| tokenToState | 300 | 280 |
| quantity formatter | 283 | 322 |

## Offline replay

From the root use pyelftools and rustc 1.95.0 (59807616e), edition 2021,
opt-level 3, ThinLTO, checked overflow, tikv-jemallocator 0.6.0 and
save-temps. The tests reject all 6,448 single-bit target mutations,
a truncated body, placed operand and missing, widened or mistyped field.
Only independent code is built or tested.

```sh
python3 -B research/work-items/RE-004-i3913-a-referrer-entry/verify.py --build
python3 -B -m unittest -v tests/test_fees_a_referrer_entry_115.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 tools/byte_window_overlaps.py
```
