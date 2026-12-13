# RE-010 · Does central arm 18 update the caller's schedule?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`, component
`action-dispatch`. Static analysis of `artifacts/node/115/hl-node` only.
All addresses are linked virtual addresses. The Rust tests exercise
independent source, with local loopback in the downstream node tests.

## Join and behavior

The signed relative entry at `0x609f00 + 18*4` selects 0x2bdae46.
The central router passes action +8 and +16 separately to 0x2c06530.
This is a different entry from the [other optional-time wrapper](../RE-010-node115-schedule-time-range/README.md).
The central wrapper resolves the effective identity and invokes the two
admission helpers with an empty key set, setting r8d to 1 for the second.
It has no prior-key tree check. The two loads at 0x2c066bc and 0x2c066c4
read the original 20 bytes saved through r13. The request at 0x2c067f9
receives that copy even when admission selected a different identity.

After admission, a set presence bit and unsigned milliseconds greater than
0x0ccccccccccccccb give 0x154 with payload 1 and skip the request. Otherwise
0x2c2cb40 receives the two words. It tests the same low bit after computing
the original user's volume, including when the request clears a schedule.
A core result word of 0x1a2 selects outer success 14.
The central call, tag checks, operand order and core hash are checked
independently against the [request and expiry evidence](../RE-010-node115-schedule-cancel-source/README.md).

`src/action-dispatch/src/selection.rs` now sends the original address and
optional deadline to `accounts.rs`. The existing MIT
`node115-schedule-cancel` crate performs the aggregation and schedule
writes. The logical host supplies a valid exchange clock and immutable
per-DEX and spot volume projections for a request. Missing clock is a
host input error. Native state always has the clock, which the request
reads only on the present, convertible deadline path. Admission returns
numeric rejection codes, without native diagnostic allocation or the
insufficient-volume floating payload. Expiry and actual order
cancellation remain separate from this handler.

`schedule_cancel_uses_the_original_volume_and_preserves_trigger_counts`
exercises an override, two restricted keys, scaled volume 99,999,999 and
100,000,000, a saturated unused raw lane, absent and present times, the
upper guard, a failed clear, replacement and a successful clear. The
test drives the existing due collector at equality, then confirms that
deadline rejection precedes the ten-trigger rejection.

## Static and compiler evidence

`records.json` binds three complete FDEs to 52 instruction witnesses.
The verifier corrupts each selected instruction in memory after reading
the target and checks that the altered witness fails. `core.log` is a
fresh verification of the prior source packet against the same ELF.
The schedule core and its implementation are hash-pinned.

`schedule.patch` extends the [account wrapper Rust projection](../RE-010-node115-account-wrappers/README.md).
Only Rust source is patched. The comparison has opaque helper bodies,
including the request. Two separate builds reproduce a **negative**
result of 879 bytes against 881 for 0x2c06530..0x2c068a1.
The guard uses a test in place of an AND followed by a comparison, and
the error and success stores have different branch placement. The full
compiler output for the root and its relocations are retained in
`rebuilt.hex` and `records.json`. Unequal extents receive no mask,
registry credit or progress change.

## Reproduction

Use Python 3.14.10, Capstone 5.0.7, patch and Rust 1.95.0. Run from the
repository root. The comparison uses optimization, overflow checks,
thin LTO and 16 codegen units. No probe binary is executed.

```sh
e=research/work-items/RE-010-node115-schedule-handler
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
export PYTHONDONTWRITEBYTECODE=1
python3 research/work-items/RE-010-node115-schedule-cancel-source/verify.py
python3 "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
python3 -m unittest -v tests.test_re010_schedule_cancel_115
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --manifest-path src/node115-schedule-cancel/Cargo.toml
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

The logs record 41 Python tests, 51 debug and 51 release dispatch tests,
strict Clippy, five request tests, 34 exchange tests and ten rebuilt node
integration tests. Local checkout prefixes are removed. No public network,
keys, captured process or chain actions were used.
