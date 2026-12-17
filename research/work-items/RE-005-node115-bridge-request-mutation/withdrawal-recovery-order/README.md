# RE-005 #3917 withdrawal recovery error precedence

Bridge, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e19feb11ffb6f2065eb3b554e9af16b904efa1aa. Independent MIT Rust.

## Reproduce

From root with Python, Capstone, GNU readelf and rustc versions in offline.log

~~~sh
q=research/work-items/RE-005-node115-bridge-request-mutation/withdrawal-recovery-order
python3 -B "$q/replay.py"
for flag in '' --release; do
  cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml $flag
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

For before.log use the new test with base machine.rs and append
`--test withdrawal_signing` to the debug command. Logs omit workspace prefixes.

## Evidence

Change types: non-ui
Proof of change: Bridge2State::sign_withdrawal skipped recovery entirely with an empty signing set. The target calls through slot 0x64e0ad8 before the history lookup. The corrected model preserves the unsigned guard, then returns 0x7e on recovery failure or 0x12e on address mismatch even with no validators or pending request.
Test results: before.log shows zero callbacks instead of one. tests.log covers both profiles, 160 single-bit signer differences, both sides of the amount limit, equality and unchanged state. All 28 mutated target instructions rejected. Base make doctor, make verify and make catalogue-check passed.
Runtime logs: offline.log gives static ELF VAs, FDEs, relative relocations and original bytes. Tests execute only reconstructed Rust.

## Interpretation and limits

0x44d7221 saves RCX in R15. Only equality at 0x44d7480 reaches the
history+0x58 load and 0x36ca5b0, before either tree probe. See also
RE-005-node115-bridge-request-abi-layout/withdrawal-reply-gates for
the initialized image projection. The logical snapshot still uses hot
addresses as signer stand-ins. UnknownValidator does not expose the
native 0x2b image. No cryptography, cleanup, full CFG, compiled match,
masks or gate claimed. Next check replay after finalization in this model.
