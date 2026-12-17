# RE-001 · Curl output lifetime and value-returning retries

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [wait](../RE-001-node115-foundation-curl-wait/) handoff moves a
single string into a borrowed specification. How does the output path
retain a usable string after an attempt takes ownership?

## Observations and reconstruction

The [verifier](verify.py) binds all six RIP-relative calls through
`0x64e0ed0` to the 192-byte function at `0x1535e50`. The call at
`0x15882a6` uses the label built with `latest_remote_index_`. The receiver
passes the address of its first field and the label to the 850-byte
function at `0x1561bb0`, with the explicit three doubles 1, 3 and 10
at `0x466aa8`. It retains ownership of the guard and the original
buffer until the result is ready. The unwind path at `0x1535efd`
calls the 148-byte destructor at `0x15380c0`.

Both the initial and subsequent attempts read the original text length,
allocate and copy for nonempty input, and pass the new buffer and
byte 2 through slot `0x64e0960`. The argument is consumed. The result
uses a separate return pointer. The caller tests the signed-minimum
niche in the first word and retains the last error. Successful text
returns without an additional conversion. The fallback delay slice and
exhaustion descriptor agree with the [unit specialization](../RE-001-node115-foundation-sleep-retry/).
The [policy](../../../src/node115-base/src/sleep_retry.rs) now returns
the successful value. The [caller and memory test](../../../src/node115-base/src/curl.rs)
retain the first attempt's string while checking the second for equal
text and distinct storage. One temporary cleanup follows both attempts.

Two codegen units recover the separate loop and the inlined normal
destruction. One inlined the retry loop and sixteen left the drop
out of line in the exploratory build. In [both integrated builds](validation.txt)
all 1,038 bytes outside 38 four-byte PC32, PLT32 or GOTPCREL operands
agree. The [records](records.json) bind the fields and addends, including
the past-end delay pointer, imports and compiler location. All 124
LSDA bytes agree without masking. Each build rejected 303 instruction
changes and 38 operand redirects. The [raw comparison input](rebuilt.hex)
contains full unlinked bodies. The [boundary](bound.rs) supplies no filesystem or process implementation.
The 737-byte reader at `0x1536720`, 530-byte removal at `0x1502b80`
and this build's 100-byte message constructor versus 110 target bytes
are retained separately. See the [independent message match](../RE-001-node115-foundation-time-errors/).
No command, captured binary, network operation or whole-component
equivalence is involved.

## Migration

The packet comes from [PR #11149](https://github.com/lalalune/hyperliquid-source/pull/11149)
at `7adac285933c50483f273e3400e0e67514ae64f7`, whose builds used edition 2024.
Edition 2021 [copies of the shared modules](../RE-001-node115-foundation-curl/base.rs) replace the PR's link against
the edition 2024 `node115-base` rlib. Both builds in the [log](validation.txt) use edition 2021 with rustc 1.95.0,
ThinLTO, optimization level 3 and checked overflow. The object bytes are unchanged.
Three first-party Foundation windows (1,190 bytes) are registered. No gate change.

## Replay

`$deps` is a release dependency directory built offline by rustc 1.95.0 with
anyhow, chrono and tikv-jemallocator. Run from the repository root.

```bash
p=research/work-items/RE-001-node115-foundation-curl-output
for i in a b; do
    bash "$p/build.sh" "work/curl-output-$i" "$deps"
    python3 -B "$p/verify.py" "work/curl-output-$i"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
```
