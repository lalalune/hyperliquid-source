# RE-001 #3929 · Which exchange replies do the 0x518xxxx writers encode?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component exchange, partial identity evidence. Reference checkout f8fdf917c3.
All addresses below are ELF virtual addresses.

## Observations

The compact JSON dispatcher at 0x4d8e0a0 references tag descriptors through
RELATIVE relocations. The borrowed MessagePack dispatcher at 0x4d8fcd0 loads
the tags from .rodata. The owned MessagePack dispatcher at 0x4d8ead0 writes
them with immediate stores. Following the corresponding calls and tail jumps
identifies the data writers below. Each length covers a complete .text FDE.
[records.json](records.json) gives the exclusive ends, FDE offsets, tag loads,
edge bytes, relocation operands, symbols, hashes and every raw difference.

| Tag | Format | Dispatcher call | Tail jump | Writer | Bytes | Raw equal | Equal outside fields |
| --- | --- | --- | --- | --- | ---: | ---: | ---: |
| twapOrder | owned | 0x4d8edd6 | 0x4e0b8be | 0x5183c20 | 1130 | 1089 | 1074 |
| twapOrder | JSON | 0x4d8e29f | 0x509e2aa | 0x5184090 | 214 | 200 | 198 |
| twapCancel | JSON | 0x4d8e60f | 0x5098d4a | 0x5184170 | 214 | 200 | 198 |
| twapCancel | borrowed | 0x4d90535 | 0x4e0fbcc | 0x5184250 | 298 | 265 | 258 |
| twapCancel | owned | 0x4d8f311 | 0x4e0d73e | 0x5184380 | 688 | 661 | 652 |
| order | owned | 0x4d8eba3 | 0x4e0f06e | 0x518a130 | 335 | 323 | 319 |
| order | borrowed | 0x4d90431 | 0x4e0d3fc | 0x518a280 | 222 | 206 | 202 |
| cancel | borrowed | 0x4d904b3 | 0x4e0d4fc | 0x518a630 | 222 | 206 | 202 |
| cancel | owned | 0x4d8f248 | 0x4e0d91e | 0x518a7f0 | 335 | 323 | 319 |
| trailingStop | borrowed | 0x4d90639 | 0x4e0c7fc | 0x518ba40 | 215 | 199 | 195 |
| trailingStop | JSON | 0x4d8e70b | 0x5072b8a | 0x518bb20 | 214 | 200 | 198 |
| trailingStop | owned | 0x4d8f49a | 0x4e0f4ae | 0x518bc00 | 325 | 313 | 309 |

The two 222-byte bodies test the named flag at +11 and use the same
`statuses` literal. Order goes through 0x52e32a0 to 0x5188f20, which reads
`totalSz`. Cancel goes through 0x52a7b90 to the previously compared
0x518a440. The 335-byte pair reaches 0x5189320 and 0x518a440 through
0x52b4250 and 0x52b2a30. The two JSON TWAP serializers use `status` but
lead to different writers with `running` and `success` respectively.
The trailing stop result carries `oid`. These chains and the reply tags
support exchange ownership, consistent with the
[order/cancel comparisons](../RE-010-i3919-exchange-order-statuses/README.md)
and [TWAP observations](../RE-017-node115-replica-twap-json/README.md).

## Reconstruction and tests

[replies.rs](replies.rs) derives Serialize and retains function pointers to
the concrete serializers. This keeps the payload boundaries visible where the
earlier response enum probe inlined the borrowed order and cancel writers.
[build.sh](build.sh) uses the locked batch-4 serde dependencies, rustc 1.95.0,
ThinLTO, overflow checks and 16 codegen units. Import limit 50 yields the
borrowed functions. At 100 the borrowed order and cancel symbols grow to 395
bytes. The owned and JSON comparisons use 100. Both limits are probe settings.

Two builds agree. All 12 S3 rows have empty attribution. Zero bodies equal raw,
12 equal outside 72 compiler RELA fields, 4,185/4,412 raw bytes and
4,124/4,124 outside those fields. [objects.bin](objects.bin) concatenates
unlinked compiler sections. Each field is four bytes with addend -4.
The checker compares PC32 literal bytes and checks PLT32 symbol roles,
target FDE starts and exact destinations. Six exchanges of destination lists
between distinct symbols with identical code fail. A low-bit change at every
byte and truncating each function also fail. No credited FDE has an LSDA.
The captured node and the probes were never run.

From the repository root on Linux x86-64 with Python 3, pyelftools, Capstone
and cached locked dependencies, reproduce the [offline log](offline.log) with

```sh
set -eu
p=research/work-items/RE-001-node115-exchange-reply-writers
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/reply-a work/reply-b; do
    python3 -B "$p/replay.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
objdump -d -Mintel --start-address=0x518a280 --stop-address=0x518a35e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x518a630 --stop-address=0x518a70e artifacts/node/115/hl-node
```

Initial capture used --record then --register and make catalogue.
The Rust type names are inferred. OrderStatus is a layout probe with surrogate
quantity and client ID serializers. Its element encoding is unclaimed. Helper
bodies, dispatchers, vtables, linked placement and unwind instructions remain
outside this comparison. No gate changes. The borrowed twapOrder probe at
limit 50 still emits separate variant and field calls, 401 bytes against
478 at 0x5183a40. Next check how those helpers inline.
