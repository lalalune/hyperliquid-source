# RE-001 | Detached disk monitor

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with integrated changes.
Static analysis and offline tests only. New code is MIT.

## Observation and reconstruction

The [production thread](../RE-001-node115-foundation-production/README.md)
calls through `0x64e11a0` at `0x15b91fd`. Its destination `0x155fae0`
passes thirteen set bytes to `0x5cbbc90`, then passes the snapshot to
`0x15643a0`. This agrees with sysinfo 0.29.11 System::new_all on Linux.
It forces the argument and settings caches in that order and drops the
report before the snapshot, including the cleanup path. The check returns
no report. There is no transmission in either compared body.

The [Rust implementation](../../../src/node115-base/src/disk.rs) takes
an injected snapshot provider. The [comparison driver](driver.rs) supplies
the published sysinfo implementation. The dependency is confined to this
probe and retains its upstream license. No original Cargo graph is inferred.
The disk vector at +392/+400 has stride 112. Total and available bytes
come from +88 and +96. At `0x1564413` a larger available value forces
the argument cache and skips that disk. A first valid reading of zero
qualifies. Subsequent ties retain the first reading. At `0x1564440` each
operand saturates independently at signed maximum after selection.
Subtraction precedes division by 2^30. Each new maximum replaces a
formatted String using the slash template at `0x43aa84`. No valid reading
forces the argument cache and returns an empty String.

## Results and limits

Both [offline runs](validation.txt) matched 783/783 non-relocation bytes
in 927 first-party bytes and 150/150 in 182 additional Once helper bytes.
[Records](records.json) and [rebuilt bytes](rebuilt.hex) retain raw data.
Only four bytes per ELF relocation are excluded. The [verifier](verify.py)
checks all 44 destinations, including both Once tables and the settings
storage. Rechecks of the 3,128-byte snapshot constructor and 1,220-byte
drop reproduce their masks and bodies without new credit or transitive
operand claims. The [settings fixture](../RE-001-node115-foundation-api-url/config.rs)
supplies a 448-byte payload. The node initializer at `0x1568b20` is outside
this comparison. No user settings or live system snapshot were read.

[Earlier attempts](earlier.json) retain the differing return stores from
unwrap_or_else and the direct addressing from compiling settings in the
same crate. An explicit option branch and separately compiled fixture
reproduce the observed code. Five new tests cover invalid and empty inputs,
ties, rounding, saturation, repeated checks and unwind. No full foundation
or whole-node identity claim.

## Replay

```sh
p=research/work-items/RE-001-node115-foundation-disk
for i in a b; do
    w=work/monitor-disk-$i
    CARGO_TARGET_DIR="$PWD/$w/alloc" cargo +1.95.0 build --release --locked --offline \
        --manifest-path "${p%-disk}-registration/Cargo.toml" -j2
    CARGO_TARGET_DIR="$PWD/$w/system" cargo +1.95.0 build --release --locked --offline \
        --manifest-path "$p/Cargo.toml" -j2
    bash "$p/build.sh" "$w/out" "$w/alloc/release/deps" "$w/system/release/deps"
    python3 -B "$p/verify.py" "$w/out"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml \
    --features tokio-supervision -j2
```
