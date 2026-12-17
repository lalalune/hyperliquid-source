# RE-009 #3923 ABCI scalar checkpoint arguments

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base ffeb7d184fbefbd1ef703b97b2689904a1f717c3. Independent MIT Rust in
src/node115-abci/src/state/restore.rs and tests/state_restore_verify.rs.

## Evidence

Change types: non-ui

Proof of change: On the base, c0 and cf01 both returned Deferred without
advancing. Now c0 consumes one byte for the unit visitor and cf01 drains
both bytes and returns data EOF [1,0x64622f0]. The previous CF rejection
packet traced a different caller (0x1b4500d). Here the actual 0x422e6aa
checkpoint call enters 0x3266520. With a fresh marker and argument zero,
0x326660e calls through RELATIVE 0x64e4220 into 0x341ff00. Both jump
tables, FDE ranges and instructions appear in offline.log (ELF VAs).
Fixed positive and negative markers share the u8 and i8 callees with cc
and d0. Numeric names are inferred from wire markers, conversion widths
and call destinations. Observe RSI bits or XMM0 bits, excluding unused
RSI for null. The Rust enum retains width, sign and floating payload bits.

Runtime logs: offline.log compares hex input | target consumed, visitor
and bits or error tag and descriptor | Rust. RE-016 interprets target
instructions through visitor entry or decoder return, checking both
spans. All 337 rows matched twice including every fixed integer, every
short width, extrema, signed zero, infinities, NaNs and suffixes.
Flipping one bit in two rotate counts, true and data EOF changed 8, 8,
1 and 42 observations respectively. No captured execution.

Test results: From root with tool versions in offline.log and ABCI lockfile

    P=research/work-items/RE-009-i3923-state-restore-height-verify/scalar-prefix
    python3 $P/replay.py >work/scalar-check
    cmp work/scalar-check $P/offline.log
    (cd $P && sha256sum -c MANIFEST.sha256)
    cd src/node115-abci
    cargo +1.95.0 test --offline --locked
    cargo +1.95.0 test --offline --locked --release --test state_restore_verify

Base plus change passed 121 debug tests with one ignored and 21 release
restore tests. No compiled byte comparison, masks, registration or gate.
Visitor acceptance and formatting remain unresolved. Next resolve the
string diagnostic split and invalid UTF-8 record in the same decoder.
