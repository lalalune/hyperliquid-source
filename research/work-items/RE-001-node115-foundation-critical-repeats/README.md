# RE-001 | Time and keys for critical-message repeat suppression

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` plus local work.
Static ELF inspection and Rust tests only.

## Which calls share a count?

The [earlier branch analysis](../RE-001-node115-critical-message-repeat-throttle)
left the time predicates open. The [caller](../RE-001-node115-foundation-critical-operation)
sets R8D to the first flag and R9D to the logical OR of the two flags.
The handler saves R9D in R13D at `0x1509b81`, then appends R13B
to the location at `0x1509bc3`. The lookup at `0x1509c3a` takes
this key and the table at state +320. The key comprises the file
contents, line and effective flag. Neither the formatted message
nor the first flag separately enters this lookup.

The occupied tag is two. For a new 88-byte row the handler fills
the first 32 bytes with the key, then two 24-byte gates with
binary64 periods 300 and 1 and absent last timestamps. The final
eight bytes begin at zero. The [verifier](verify.py) checks both
calls through `0x64e0008` and the complete 416-byte time predicate
at `0x154ce40`. See the [time conversion](../RE-001-node115-foundation-cadence)
and [gate implementation](../../../src/node115-base/src/cadence.rs).

An absent last timestamp admits the event. Thereafter admission
requires a timestamp strictly later than the previous admission
plus the interval in seconds. The first five-minute admission
skips the second gate and keeps the count. The first repeat can
therefore pass the one-second gate immediately. Subsequent short
admissions drain the count. When neither gate admits, `0x150a083`
saturates the counter and writes the signed-minimum sentinel.

The [Rust implementation and tests](../../../src/node115-base/src/repeat_throttle.rs)
cover both exact deadlines, a preserved count across the long gate,
earlier timestamps, saturation, grouping by flag, file and line.
The decision names describe the observed branches. The downstream
formatting, message delivery and outer admission policy remain open.

## Comparisons

The [probe](support.rs) uses the production row definition with Fx
hashing and retains the shared table growth code. A one-unit build
had an 883-byte entry function. The 16-unit [build](build.sh)
exposes the inner 844-byte entry at `0x15550f0` with separate bcmp
and reserve bindings. The reserve path at `0x155b1e8` passes the
88-byte stride and the callback at `0x155bd80`. All 418 callback
bytes agree. These two sysroot HashMap bodies earn dependency
credit only. The 1,434-byte reserve body against 1,430 target bytes
remains excluded. See [raw bytes](rebuilt.hex), [records](records.json)
and [offline output](validation.txt).

The production rebuild also changed a local LLVM suffix in two
accumulator records. Both builds reproduced the same update and
identical object bytes. The [critical counts](../RE-001-node115-foundation-critical-counts)
and [operation](../RE-001-node115-foundation-critical-operation) replays
passed unchanged against both new builds.

## Reproduce

Use the dependency trees prepared in the critical counts packet.
Run from the repository root.

```bash
p=research/work-items/RE-001-node115-foundation-critical-repeats
for i in a b; do
    w="$PWD/work/critical-$i"
    bash "$p/build.sh" "$w/repeat" "$w/rate/release/deps" "$w/maps/release/deps"
    python3 -B "$p/verify.py" "$w/repeat"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked --features tokio-supervision
```

No captured node execution or component-wide identity is claimed.
