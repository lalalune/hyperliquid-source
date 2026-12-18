# RE-008 #3926 · How do consensus time and reason enter the JSON map?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 6cd3e447ba. ELF virtual addresses, exclusive ends. Partial
comparison only. Both new entries are serde_json dependency instances
under foundation. No first-party or gate credit.

## Evidence

[offline.log](offline.log) follows the calls from the
[consensus JSON derives](../RE-008-node115-consensus-json-value-serialize/README.md).
ClientBlock calls 0x51112f0 from 0x4ec9c66 for time at +48. A second
call at 0x4ec8d24 in LogBlock passes +216 and the same key at 0x459e8c.
Change calls 0x5112bb0 at 0x4ec9408 after prev_round and round. The
model puts reason at +0 and the two rounds at +160 and +168.

| Key | Complete FDE and Rust STT_FUNC | Raw | Outside RELA | Placed |
|---|---|---:|---:|---:|
| time | 0x51112f0..0x5111551 | 553/609 | 553/553 | 609/609 |
| reason | 0x5112bb0..0x5112dfa | 530/586 | 530/530 | 586/586 |

Both paths allocate and copy the key and replace the pending key
at map +72. The time path calls 0x51040f0 at 0x51113cb. The reason
path passes the payload to 0x4ec9dc0 at 0x5112c76. The error paths
release the allocated key for nonzero length. Successful conversions
reach IndexMap insert_full at 0x4ef0f40 and can drop a replaced value
through 0x50f0750. On the raw-value branch the overlapping 16-byte
constants at 0x4536b0 and 0x455fd0 cover all 30 bytes of the private
serde_json token. The reason branch additionally compares the first
payload byte with one at 0x5112d9f. Both end at the syntax error call
through 0x64e0b08.

## Implementation and controls

[build.sh](build.sh) uses the locked MIT
[value probe](../RE-008-node115-serde-json-newtype-variant/README.md),
chrono 0.4.38, serde_json 1.0.154 with preserve_order and raw_value,
indexmap 2.10.0 and tikv-jemallocator. It appends [reason.rs](reason.rs)
and substitutes a derived newtype around NaiveDateTime in both block
types. The bare type produces 833 bytes and two collect_str calls,
including the raw emitter path. The newtype keeps the value formatter
and makes the raw emitter reject the newtype. This supports a wrapper
or equivalent behavior. It does not identify the original Rust type.

Two optimized builds of the model at level 2 with eight codegen units,
ThinLTO, overflow checks and a level 3 driver reproduce the same
[bodies.bin](bodies.bin) and [census.json](census.json). The two
complete callers at 0x4ec9b90 and 0x4ec9310 also match after placement
(559 and 504 bytes). Level 3 for the model retains both field bodies
and matches the registered insertion and drop sections (1,957 and 417
bytes), including their 49 placements. At level 2 those helpers
measure 1,947 and 273 bytes. At level 3 the callers shrink to 441 and
386 bytes. These compilation choices are hypotheses.

[census.py](census.py) checks 14 four-byte PC32, PLT32 or GOTPCREL
fields per new body. Each signed displacement equals endpoint minus
field VA minus four. It checks dynamic slots, imports, key bytes,
token fragments and the resume PLT. Zero raw-equal and two qualified
windows. Swapping the token operands, changing the extent by one,
and all 1,195 individual low-bit flips fail the placed comparison.
Ignoring the mask contents alone misses 112 flips. CIE and CFI agree
apart from personality placement, frame links, PC and zero padding.
LSDA bytes agree for both fields and the date formatter.

## Formatter and limits

The formatter at 0x51040f0 matches all 251 bytes after placement,
including chrono date and time Debug slots. The previous comparison
left method slots open. The verifier follows RELATIVE entries from
the String writer table at 0x64a1528 and the secondary table at
0x649f870. It compares both copies of String drop, write_str and
write_char and the shared write_fmt at 0x4f2cdb0. The error vtable
at 0x64a19b0 leads to the 25-byte fmt::Error Debug at 0x4fcd370.
The panic path includes the full message and alloc/src/string.rs
2916:14. These comparisons carry no additional window credit.

The reason payload model uses layout stand-ins. Its serializer
measures 805 or 776 bytes against 574, despite the match of the
enclosing field. The [separate reason comparison](../RE-008-node115-consensus-identity-batch-32/README.md)
uses different stand-ins. Next isolate its four variant field calls
in this build. The LogBlock caller beyond the time edge, deeper
allocation and panic paths, all helper unwind records and the original
build graph remain outside the claim. No whole-component denominator.

## Reproduce

From the repository root with Python 3.12, pyelftools, Capstone and
rustc 1.95.0 on Linux x86-64. Static ELF and saved post-LTO objects
only. Cargo builds offline. Neither captured nor probe programs run.

```sh
p=research/work-items/RE-008-node115-change-time-fields
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/"*.rs
bash "$p/build.sh" >work/change-time.log
cmp "$p/offline.log" work/change-time.log
objdump -d -Mintel --start-address=0x51112f0 --stop-address=0x5111551 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5112bb0 --stop-address=0x5112dfa artifacts/node/115/hl-node
```
