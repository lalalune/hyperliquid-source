# RE-001 #11362 · Borrowed recursive DbOrder serializer

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fffdc519955b6e39cce97d705d7365517e81e646. Scope is this packet.
Propose orderbook for the shared DbOrder schema with info-api as an
L4 consumer. This is functional attribution. Original type, source file
and crate remain open.

## Evidence

Earlier cloid-field-keys and direct-order-callers identified individual
fields and the paired collector. The historical owner row for ELF VA
[0x25ddab0,0x25ddf26) is unknown. This checks the complete record against
a borrowed Rust instantiation and traces both recursive transitions.

* Six direct calls in four enclosing FDEs. At 0x23f7471 the original
  record is passed between dbOrder and priorityRate. The latter checks
  tag +168 and loads +172. The L4 row at 0x22b8700 passes +8 for tag 1
  or forwards +32 through the tuple writer at 0x2295cb0.
* 0x25ddd65 takes +48 and 0x25ddd71 calls 0x260f920. Two conditional
  tail branches reach 0x21f6dd0. At 0x260f924 the serializer byte +11
  is zero. At 0x260f964 the children key write returned tag 2 and RDX
  has been restored. A key error returns without collecting the children.
  Searching only E8 and E9 misses both edges.
* The collector calls back at 0x21f6e93, 0x21f6ec9 and 0x21f6fcd.
  Its buffered path reaches the owned sibling as shown in direct-order-callers.
  The rel32 census covers E8/E9 and 0F 80..8F in .text (file VA minus
  4096), checked against decoded FDEs. Short branches, indirect references
  and other sections are outside this census.

## Implementation and comparison

Reuse the independent direct-order-record Rust probe, locked dependencies
and flags. Change the temporary Encoder to borrow a vector. Two fresh
builds select identical bytes via the record export's PLT32 relocation.
Selecting by a write_map_len call instead gave the wrong 959-byte sibling
during exploration. It tests +27. The exported function's callee and the
target test +11. The source inlines map header de 00 10 and passes 16 to
write_array_len. The target calls both length helpers with 16.

All 19 ordered record offsets agree, including the final +148 adjustment.
The 14 parent keys agree, with timestamp and children in helpers.
Side byte 1 selects A and the other branch selects B in the target.
The log checks all 27 target calls and 31 source call relocations in
order against separate plans. Differences include an inline target side
choice, a separate target size helper at 0x24a5a00 and source reserve
calls. The size helper uses the same format and free slots as limitPx.
This supports shared amount handling across the fees-labelled helper and
orderbook. Transitive behavior, error equivalence and final layout are open.

Controller candidate for extent-mismatch only, one complete pair.
Target 1142 bytes, SHA-256
885ff98802ea751ec22313e907885e7e32cbf22277dc26fda1987942d8cc8039.
Source 1083 bytes, SHA-256
a31e94ae39802f36f108233a0f6289186fdb523616e9b47f09cf7980e479034d.
Unmatched 1/1, raw exact 0, normalized only 0. No masks or aligned credit.
No gate requested. Next compare the record's +48 field helper against
the compiled recursive collector, including the buffered writer switch.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), offline Cargo,
Python 3 with Capstone and pyelftools. From root with fresh work paths,
compile probes only. The log begins with the verified digest and versions.

```sh
d=research/work-items/RE-001-node115-function-owners/borrowed-order-record
bash "$d/build.sh" work/i11362-good2
bash "$d/build.sh" work/i11362-good3
bash "$d/build.sh" work/i11362-bad2 negative
python3 -B "$d/replay.py" work/i11362-good2 work/i11362-good3 work/i11362-bad2 > /tmp/i11362-borrow.log
cmp /tmp/i11362-borrow.log "$d/offline.log"
```

The negative build keeps the same length. Replay detects both the reversed
+96/+104 offsets and triggerPy in place of triggerPx. See offline.log for
the raw instructions, references, hashes, exclusions and projections.
