# RE-004 #3913 trial fallback failure selection

Fees, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 71278576aa6ea0e35a2ff2ef5f0335621414d2b8. Independent action edit in
src/node115-fee-trial/lib.rs with tests/contract.rs and unchanged lock.
Rust core comparison uses the installed 1.95.0 toolchain under its
upstream terms. No extracted body is used as an implementation.

## Evidence

Change types: non-ui

Proof of change: before.txt shows both added tests failing with the base
library. Empty input stopped at UnsupportedString. It now returns 0xb0
before later length errors. A preceding length failure still wins, as
does the disabled gate. A valid separated decimal still bypasses FromStr.

Runtime logs: static.txt gives ELF VAs, full target FDE dumps, raw source
symbol bytes, hashes, 24 rejected instruction mutations and resolved
calls. 3c184d6 calls 36a5540. Three slots call 43099f0 directly via
64e4e60 and field four via 421e4e0, which also forwards ax at 421e5bb.
The converter copies the error status at 36a57df. The trial action
bypasses templates at 3c184e9 and stores cx at 3c18623.

Empty and illegal initial bytes reach 5c45b60 (tag zero). 4309a19
accepts tag 6 directly. Otherwise 4309a48 calls 16876b0 with the
original string. A parse error writes 0xb0 at 4309a55. On success,
4309a6a clears the sign via a mask and 4309a84 branches for absolute
bits at least 7ff0000000000000, selecting the same status at 4309b19.
Inference: Rust core parsing followed by is_finite implements this
failure split. Finite fallback still needs the native conversion to
decimal, so it keeps the owned unsupported outcome and field index.

Test results: after.txt records fmt, Clippy and 14 tests in each profile.
Tests cover 15 failing inputs in all four positions, mixed signs/case,
exponent overflow, malformed input, precedence and no user writes.
rebuild.txt records identical release test executables in separate
target directories. Both produced identical static replay output.
No captured binary executed.

## Full extent comparison

The linked action calls the core FromStr symbol through a RELATIVE slot.
For the following complete FDE/symbol pairs only rel32 calls and RIP
disp32 operands listed in static.txt are excluded. Each equal-length
pair rejected a changed first opcode. Counts are local to this packet.

| Rust core target VA | raw equal | size | masked bytes | other differences |
|---|---:|---:|---:|---:|
| 16876b0 FromStr | 1328 | 1402 | 80 | 0 |
| 16822e0 parse_number | 1230 | 1238 | 8 | 0 |
| 167c730 compute_float | 373 | 377 | 4 | 0 |
| 167e8d0 round | 249 | 249 | 0 | 0 |

The replay checks each destination against the corresponding symbol
or data, including the 10416-byte power table, 23 doubles, sign mask,
NaN, infinity and parse.rs location (line 173, column 19). Two other
table references compare 16 bytes each only. slice_index_fail is
resolved by symbol, its body remains open. Decimal sequence parsing
1681ea0 (1086/1087), left shift 167e4a0 (563/560) and right shift
167e6e0 (482/487) differ in target/source size. No alignment or
credit for those three. No exact slow-path or whole action claim.

Controller candidates only if absent from existing rust-core coverage:
the four equal-length rows above. No first-party registration or gate
requested. Next trace finite fallback at 4309ae6 and decimal overflow.

## Reproduce

From root, Python 3.12, Capstone 5.0.7 and tools in after.txt. For
before.txt run the filtered contract tests (fallback_status) against
the base library. Link addresses depend on the source revision.

~~~sh
d=research/work-items/RE-008-node115-fee-trial-source
p=$d/fallback-status
c=src/node115-fee-trial
python3 $d/verify.py | diff - $d/verification.json
(cd $c && cargo fmt -- --check && cargo clippy --offline --locked --all-targets -- -D warnings && cargo test --offline --locked && cargo test --offline --locked --release)
cargo test --manifest-path $c/Cargo.toml --offline --locked --release --target-dir work/i3913/rebuild
for out in $c/target work/i3913/rebuild; do
  python3 $p/replay.py $(find $out/release/deps -name 'contract-*' -executable | head -1) | diff - $p/static.txt
done
sha256sum -c $p/rebuild.txt
sha256sum -c $d/MANIFEST.sha256
sha256sum -c $p/MANIFEST.sha256
~~~
