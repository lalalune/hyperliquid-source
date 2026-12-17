# RE-012 #3911 | How does the writer render a drained read site?

Transport, src/net-utils/src/rw_lock.rs and rw_lock/tests.rs. Linux x86-64
node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f6f8fed12c0159bc641db2326aa7c7d1a3cc7b50. Static ELF VAs only.

## Observations

[Selected bytes](target.log) extend the [lock profile](../RE-012-node115-lock-profiles/README.md)
and [UTC tick](../RE-012-node115-utc-cadence/README.md). The enabled writer
passes lock+0x30 through 0x64e70a0 at 0x4fcaf9a. In 0x47718a0 the tick
and nonzero count gate the drain. The old table pointer and count go to
rsp+0x30 and +0x50. At 0x4771990 the call to 0x476be20 passes rsp+0x18.
That helper copies 64 bytes and calls 0x477cb30 at 0x476be55.

The first 48-byte bucket and loop buckets have parallel paths.

| First word | First entry | Further entries | Destination |
| --- | --- | --- | --- |
| nonzero | 0x477cc06 | 0x477cf4b | 0x64e0b00 → 0x1508b00 |
| zero, positive length | 0x477cce8 | 0x477d004 | 0x64df508 → memcpy |

Nonzero passes the three key words by address. The [callback bindings](../RE-001-node115-rpc-location-format-arguments/README.md)
and [stream order](../RE-001-node115-rpc-format-stream-callback-order/README.md)
explain the path, colon and decimal u32 at +16. After formatting, scalar
0x1508ce1..0x1508cfd selects 0x3a for 0x2f. The four-byte unroll repeats
this selection. Both SIMD loops use the same byte masks and replacement
vectors. Zero first word uses the second word as source and third as
length. Zero length skips copying at 0x477ccc8 and 0x477cfcd.

## Interpretation and limits

ReadSite::report_key renders Caller as path:line with every slash changed
to a colon. Named retains its bytes. This projection can collide, so the
existing typed map stays intact. The test covers empty, repeated slashes,
UTF-8, zero and maximum line, and a collision. No backend integration,
ordering, collision policy, binary match, default tracking period or gate
claim. Next trace duplicate rendered keys through 0x477c6b0.

## Offline replay from repository root

~~~sh
make index fde-index
p=research/work-items/RE-012-node115-lock-report-key
mkdir -p work/lock-key
bash "$p/replay.sh" > work/lock-key/target.log
diff -u "$p/target.log" work/lock-key/target.log
bash "$p/check-key.sh"
(cd src/net-utils && cargo +1.95.0 test --locked --offline --lib rw_lock::tests::delay_report_keys_format_only_caller_locations)
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/verify_imports.py
python3 tools/verify_packets.py
~~~

GNU objdump decodes from FDE starts, selecting listed instructions and
omitting symbol annotations. No byte masks. Six branch/call displacement
and five data mutations rejected in memory after digest verification.
[Check excerpts](check.log) show the same new test on base and changed
Rust declarations extracted without derives or layout attributes. Only
this isolated semantic test ran. Offline Cargo lacked futures-util before
and after. Imports passed. Global packet verification failed on the
unrelated tools/catchup_initial_state_115.py digest before adding this
packet. No change to that packet or the prior i3911 rebuild.
