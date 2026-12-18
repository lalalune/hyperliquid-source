# RE-005 #3912 · TWAP field dispatch and the asset newtype

Component `action-wire`, node #115 Linux x86-64, ELF virtual addresses.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline bb53a6b339. Static comparisons only. All ten helpers
already have registrations under foundation and orderbook. Zero new windows.

## Evidence

Do the buffered TWAP visitors treat asset and minutes alike? The calls
at offset 50 in 0x3c4b540 and 0x3c4b690 reach the 5416-byte and
7095-byte FDEs below. Signed 32-bit offsets from each table base lead
to six field handlers and a seventh case. The duplicate branch supplies
a one-byte key and the format string at 0x43351a. Both tables give
a, b, s, r, m, t in that order.

| Visitor | Table | a boxed / direct calls | s call | m call |
| --- | --- | --- | --- | --- |
| 0x39d5fd0 | 0x7a66ec | 0x39d6540 / 0x39d67e1 | 0x39d6623 | 0x39d65a3 |
| 0x3a39b90 | 0x7a8554 | 0x3a3a1ca / 0x3a3a4b8 | 0x3a3a2db | 0x3a3a23f |

At 0x39d6513 and 0x3a3a1a0 the a case tests tag 0x13. Equality
loads a pointer and copies two 16-byte chunks from its pointee.
Inequality passes the existing Content directly. Both calls in each
visitor reach the same u32 reader. The s and m cases go directly to
the string and u64 readers after the missing-value sentinel check.
This supports a serde newtype around a and a scalar path for m.
AssetWire is plausible from the Order serializer, but this reader
alone cannot identify the wrapper. The b, r and t cases have a sentinel
of 2 and share a cleanup destination at 0x3b62630.

The string calls at 0x39d6266 and 0x39d62f4 reach 0x3bcfe30.
The corresponding calls at 0x3a39ef9 and 0x3a39f87 reach 0x3bcff30.
Both 247-byte readers return field index 6 on a miss, including
length zero and lengths above ten. The byte-buffer paths at 0x39d62cd
and 0x3a39f60 reach 0x3b9cdb0 and 0x3b9d730. Their free operands
resolve via 0x64df4a0 to 0x635de30.

Case 6 at 0x39d6791 or 0x3a3a468 tests the pending value tag against
0x16. For a present value it calls 0x3b62630 and jumps back to
0x39d6160 or 0x3a39e00. This supports ignoring unknown map keys
with a value. The RE-010 TwapWireSerde declaration uses
deny_unknown_fields. Adding just that attribute gives 263 and 285 bytes
for the string visitors, against two 247-byte targets. This finding
applies only to these two readers.

## Caller and callee checks

The existing [RE-008 packet](../RE-008-fam-a-order-decoders/README.md)
includes complete compiled parent and visitor functions.
The replay verifies each body and its FDE again, then checks four
incoming call sites and twenty outgoing sites against the recorded
PLT32 fields and the target destinations. The caller at 0x3a49750
calls 0x3c4b540 at 0x3a49be5 and 0x3a49d73. At 0x3a2e0c0 the sites
0x3a2e615 and 0x3a2e77b call [0x3c4b690](../RE-005-i3912-twap-convert/README.md).
The visitors at 0x39d5fd0 and 0x3a39b90 match 4920 and 6615 fixed
bytes respectively in that build. The RE-008 masks use four-byte
PC32, PLT32 and GOTPCREL fields. The exact addends are retained in
its census. These checks establish target edges and the presence
of corresponding compiled call relocations. They do not establish
an identical linked graph. No extra credit for those four functions.

## Implementation and comparison

[twap.rs](twap.rs) instantiates primitive readers with the TWAP keys
and aliases. It leaves the asset unwrapped to isolate the u32 reader.
It also lacks the RE-008 defaults for r and t.
Its visitors measure 5601 and 7074 bytes. Neither fits the target.
Error type assignments are inferred from the instantiations and
wrapper layouts. A DeserializeSeed symbol alone cannot resolve T.

| Field | JSON helper | Fixed | MessagePack helper | Fixed |
| --- | --- | ---: | --- | ---: |
| a | 0x396e460 | 368/368 | 0x396ecb0 | 588/588 |
| m | 0x396ef80 | 294/294 | 0x396fb20 | 487/487 |
| s | 0x398c560 | 345/345 | 0x398c430 | 248/248 |
| string key | 0x3bcfe30 | 239/239 | 0x3bcff30 | 239/239 |
| owned bytes key | 0x3b9cdb0 | 440/440 | 0x3b9d730 | 440/440 |

Ten full object functions and ten complete FDEs yield zero raw
matches and ten relocation-qualified matches. Of 4196 bytes, 3716
are raw equal. Only 127 four-byte PC32, PLT32 or GOTPCREL fields
are masked. Addends are -4 except for four PC32 operands with +36
for the second table after ten 4-byte entries. All 3688 fixed bytes,
160 relative jump table entries and 82 decoded CFI rows agree.
For the same-size pairs both object FDEs give identical rows.
The two string-key functions have no extra rows. [comparison.json](comparison.json)
retains raw differences, hashes, masks, operands and CFI.
Case arrays hold the handler, duplicate path, key, formatter, format
literal, first call and destination, followed for a by the tag test
and direct call. Compiler symbol hash suffixes are omitted.

## Reproduce

From the root with rustc 1.95.0, Python 3.12.3, GNU readelf 2.42 and
Capstone 5.0.7. The build uses the locked offline RE-010 deserializer
harness for serde, serde_json, rmp-serde and tikv-jemallocator. The driver uses ThinLTO,
five codegen units, opt-level 3 and overflow checks. Neither captured
executables nor the compiled driver are run.

```sh
p=research/work-items/RE-005-i3912-twap-fields
for n in a b; do
  bash "$p/build.sh" "work/twap-fields-$n"
  python3 "$p/check.py" "work/twap-fields-$n"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

[Both builds](offline.log) reproduce the record. A last-byte mutation
initially survived where the last byte was relocated. The controls now
reject changes to the first and last fixed bytes of every helper and
one entry in each of 14 helper jump tables. The remaining call and
data referents, vtables, exception tables beyond decoded CFI and linked
layout remain open. No gate change. Next check the JSON wrapper error stores at 0x3c4b5da.
