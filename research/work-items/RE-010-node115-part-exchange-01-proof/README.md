# RE-010 #3919 backstop lot conversion in exchange

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Worker part-exchange-01.

## Observations

The 501-byte caller FDE at 0x2c75420 skips zero amounts. It saves RCX
and RSI in R14 and R15 and passes them as RDI and RSI with RDX pointing
to state +0x90. The indirect call at 0x2c7556e resolves via RELATIVE
slot 0x64e4ef0 to the 220-byte FDE at 0x434f580. The caller takes the
unsigned minimum of RAX and the prior quotient, then skips zero on the
sell path. See static.log for bytes, branch targets and FDE hashes.

The helper checks RSI against [RDX+0x28] before indexing 0x158-byte
rows. Subtraction of byte +0x48 from +0x49 branches on borrow. The
power ladder checks multiplication overflow at 0x434f629 and rejects
high exponent bits. Both decimal failures reach spot_meta.rs 1206:57.
Index failure reaches 119:33. The interpreter stops at the respective
indirect calls using the location in RDI. It visits all 65 instructions
across 261 probes. Changing only JO to JNO in memory lets difference
20 return 2 for u64::MAX. The stored ELF stays untouched.

## Interpretation and limits

Following RE-010-node115-backstop-order, these are amount, requested
token and spot metadata. The Reserve and SpotView inputs, pair tick
from l1-shared and set_bole sizing remain unchanged. Exchange now checks
the requested row separately from the pair base and uses the existing
node115-assets SpotTokenMeta::wei_per_sz. The prior unchecked pow panicked
in debug and could wrap in release. The test supplies an inconsistent
listing to isolate the index check. Reachability of malformed metadata
on chain is unknown. MetaError represents the target panic paths without
reconstructing unwinding. Only the helper is interpreted here. The caller
is statically decoded and exercised through Rust with synthetic market
inputs and existing fixtures. No captured code ran.

The helper is already registered as node115-fp-i3908-b2-assets-434f580.
The caller is a remaining comparison candidate. No new compiler identity,
gate or byte credit is claimed.

## Evidence

Change types: non-ui

Test results: Linux x86_64, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
(59807616e). Base make doctor and make verify passed. Replay from root
with assertions enabled.

```sh
p=research/work-items/RE-010-node115-part-exchange-01-proof
python3 "$p/verify.py" > work/ex-static
diff -u "$p/static.log" work/ex-static
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check src/exchange/{src,tests}/backstop_order.rs
CARGO_TARGET_DIR=work/part-exchange-target cargo +1.95.0 test -j2 --locked --offline --manifest-path src/exchange/Cargo.toml --test backstop_order
CARGO_TARGET_DIR=work/part-exchange-target cargo +1.95.0 test -j2 --locked --offline --manifest-path src/exchange/Cargo.toml --test backstop_order --release
```

Proof of change: The initial test failed on the base at difference 20.
The final test adds the valid 0..19 sweep and passes both profiles.
It checks all 256 differences at u64::MAX with the caller cap applied,
the one-lot threshold, equal decimals, zero amount, underflow and missing
row. The existing 880 rows still yield 598 orders and 282 skips.

Runtime logs: rust.log contains compact Cargo excerpts including the
original failure. static.log records the offline comparison and control.
