# RE-001 · Curl wait handoff and download failure

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This extends the [builder evidence](../RE-001-node115-foundation-curl/)
through consumption of the prepared text and optional guard.

## Handoff

The [library](../../../src/node115-base/src/curl.rs) moves the text into
a wait specification with byte 2. Its meaning remains opaque. At
`0x1535d8f` the call passes this object, the 17 bytes at `0x466ae3`
and a three-element slice at `0x466aa8` to the
[retry function](../RE-001-node115-foundation-sleep-retry/).
Those doubles select delays of 1, 3 and 10 seconds after the initial
attempt. The [probe](backend.rs) instantiates the real generic
retry loop with an [offline callback](bound.rs). The 562-byte retry
body is checked again without new credit. A borrowed callback added a
second pointer and produced a 269-byte handoff. Capturing it by value
with a reference to the specification reproduced the single pointer
and 256 bytes. The test observes the guard during the call, then
checks one cleanup on success and one during unwinding.

The [verifier](verify.py) checks the calls in the enclosing 3,393-byte
function at `0x15a12e0`, including the two direct calls to `0x15a3800`,
the wait slot, the binary download label and both .asc descriptor uses.
This motivates node-runtime attribution for the caller and its failure
closure. The enclosing function remains outside this comparison.
The [driver](driver.rs) models the owned URL plus optional four-state
body. It sets a present five-second connection timeout in each arm,
selects the corresponding preparer and transfers a success to
`0x64e0ec8 -> 0x1535d50`. The closure at `0x15a3970` formats the error
with Display, then releases it. The linked format helper selects the
owned String or static message constructor. The verifier checks both.

A common request local produced 378 bytes, and two direct temporaries
produced 356. A temporary on the absent arm and a local with the timeout
set after construction on the present arm reproduce the stack reuse
and store order. Moving the timeout declaration first produced the
observed stores while preserving both preparation bodies. These are source hypotheses. The original names and body type are unknown.

| Start | Bytes | Attribution |
| --- | ---: | --- |
| 0x1535d50 | 256 | Foundation wait handoff |
| 0x15a3800 | 368 | Node runtime dispatch |
| 0x15a3970 | 98 | Node runtime error conversion |
| 0x15b1300 | 58 | anyhow dependency |

Both [runs](validation.txt) agree on 668 bytes outside 28 four-byte
PC32, PLT32 or GOTPCREL relocations. The [records](records.json) bind
each destination, reject 28 redirects and 23 other mutations, and
retain 84 LSDA bytes with no masking. See [raw bytes](rebuilt.hex).
The callback, payload storage, suffix and removal effects, other callers
and full component identity remain open. No target, shell command,
download or network operation was run.

## Migration

The packet comes from [PR #11149](https://github.com/lalalune/hyperliquid-source/pull/11149)
at `7adac285933c50483f273e3400e0e67514ae64f7`, whose builds used edition 2024.
Edition 2021 [copies of the shared modules](../RE-001-node115-foundation-curl/base.rs) replace the PR's link against
the edition 2024 `node115-base` rlib. Both builds in the [log](validation.txt) use edition 2021 with rustc 1.95.0,
ThinLTO, optimization level 3 and checked overflow. The object bytes are unchanged.
Only 0x1535d50 is registered here. The two node runtime bodies are left to
that component and the anyhow body already has a registry owner. No gate change.

## Replay

`$deps` is a release dependency directory built offline by rustc 1.95.0 with
anyhow, chrono and tikv-jemallocator. Run from the repository root.

```bash
p=research/work-items/RE-001-node115-foundation-curl-wait
for i in a b; do
    bash "$p/build.sh" "work/curl-wait-$i" "$deps"
    python3 -B "$p/verify.py" "work/curl-wait-$i"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
```
