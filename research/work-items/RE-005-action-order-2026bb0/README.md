# RE-005 #3912 · Buffered OrderAction readers

Action-wire on Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source reference 41df22b54b. Static ELF VAs. Two vendored-crates
dependency windows. No first-party credit and no gate change.

## Results

The [RE-008 probe](../RE-008-fam-a-order-decoders/) left both OrderAction
parents open. The same source now gives the two complete FDEs below.
Each is a serde 1.0.229 ContentDeserializer::deserialize_struct
instantiation. Both placed CIEs, FDEs and LSDAs agree.

| Error family | Half-open FDE | Raw equal | Fixed equal | FDE / LSDA bytes |
| --- | --- | ---: | ---: | ---: |
| JSON | [0x2026bb0, 0x2027bd8) | 3813 / 4136 | 3780 / 3780 | 84 / 169 |
| MessagePack | [0x20c8420, 0x20c9906) | 4995 / 5350 | 4970 / 4970 | 84 / 161 |

Zero raw-equal and two relocation-qualified bodies. 8808 / 9486 bytes
match raw, 8750 / 8750 outside relocations. Mask exactly the four-byte
operands in [comparison.json](comparison.json). JSON has 36 PC32, 35 PLT32
and 18 GOTPCREL. MessagePack has 40, 37 and 18. [bodies.bin](bodies.bin)
contains the two distinct compiler sections, JSON first.

## Addresses and controls

All offsets below point to the displacement unless specified otherwise.
Out-of-lane callers supply incoming references only. The descriptor at
0x642b148 names OrderAction with three elements. Both key lists spell
orders, grouping, builder. Reversed keys, a two-element descriptor,
a truncated or corrupted dispatch table, and first and last unmasked
bit flips fail the replay.

| References | JSON | MessagePack |
| --- | --- | --- |
| Incoming calls | 0x2b817d0 +2903, 0x2880330 +590 | 0x2b84370 +2918, 0x287fd30 +693 |
| Descriptor, key lists | +1704, +792, +859 | +2041, +939, +1009 |
| 15-entry switch | +378 | +372 |
| Order vector | +1269, +1822 to 0x1fea890 | +1442, +2183 to 0x1fe9ab0 |
| Optional builder | +1413, +2772 to 0x200aad0 | +1616, +2409 to 0x200da20 |
| Grouping enum | +1113 to 0x1ff5e80 | +1251 to 0x1ffdfd0 |
| Grouping conversion | +3165 to 0x241c0b0 | +4066 to 0x241c160 |

[build.sh](build.sh) uses the existing locked RE-008 wires harness with
the [RE-006 accepted-first conversion](../RE-006-node115-order-wire-try-from/).
The probe uses MaybeUninit for the inactive error detail field. Only kind
and code are set on the grouping error path. In the compiled readers the
stores write 0xb6 and 3 at instruction offsets +2517 and +2527 for JSON,
+1783 and +1793 for MessagePack. Explicitly copying the inactive detail
in an earlier probe produced 4248 and 5491 bytes. An initial family B
probe without the grouping conversion gave 4205 and 5404 bytes.

The inline predicate at JSON +1145 and MessagePack +1274 compares tag
against 3 and rate unsigned against 100000001. It combines the results
with OR. The same tests appear in the separate conversions at +85 and
+58 respectively. Inference for tags 0 through 3 and u32 rates follows
the checked instructions. Only tag 3 rejects 100000001 and u32::MAX.
All four accept zero and 100000000. This is static predicate evaluation.

Builder.s uses a defaulted Vec of shares. The single-change control
uses Option of Vec, giving 4177 JSON and 5306 MessagePack bytes.
This supports the vector layout. The parent alone does not identify
all defaults, element conversions or the original error type.

## Dependencies and limits

[order.py](order.py) resolves all 47 in-lane PLT32 sites through their
object definitions. Nine JSON destinations and thirteen MessagePack
destinations share three bodies, including cleanup at 0x21d89e0.
Eighteen of nineteen distinct helpers agree outside relocations.
MessagePack custom error at 0x18bdbb0 is 220 bytes versus 218.
The MessagePack map-end helper at 0x21defe0 has four extra trailing
FDE padding bytes, with matching LSDA. No helper or twin registrations.

The [PC32 checker](../RE-005-action-buffered-2097210/referents.py)
only selected family_b objects. It could not open the deps_content
units for these two functions. The optional file pattern keeps the
family B default. Check all 76 PC32 references including both tables,
all slices, formatter references, vtable sizes and method boundaries.
Locations retain the crate-relative src/private/de.rs suffix and exact
line and column. Object build path prefixes and lengths are excluded.
[offline.log](offline.log) lists call destinations and method slots.
GOT bindings, out-of-lane calls, vtable methods and transitive closure
are not established by those references. Next isolate the MessagePack
custom error layout at 0x18bdbb0 without losing either parent match.

## Reproduction

From the repository root on Linux x86-64 with Python 3 and Rust 1.95.0.
Offline release builds with ThinLTO, overflow checks, v0 symbols and
saved object files. No captured node, visor or harness execution.

```sh
p=research/work-items/RE-005-action-order-2026bb0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" work/order29d
bash "$p/build.sh" work/order29e
bash "$p/build.sh" work/order29f optional
python3 -B "$p/order.py" --objects work/order29d
python3 -B "$p/order.py" --objects work/order29e --optional work/order29f | cmp - "$p/offline.log"
python3 -B "$p/order.py"
```

Both builds must reproduce the stored bodies and report exactly.
Use `--write` with an object pass to regenerate and `--register`
on the stored replay to update the owning shard.
