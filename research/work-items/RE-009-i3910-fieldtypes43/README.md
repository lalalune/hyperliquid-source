# RE-009 / #3910 · Types in the Locus BolePool capture

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source inputs were checked at `d4566b0aaf3c228b9e6c77965a486df9ebc61e9d`.
This is static evidence for the 336-byte object captured at Locus +0x670.
It adds no code windows, registrations or coverage. The target was never run.

**Finding.** The two counters at +0x110 and +0x118 decode as `usize`.
The words at +0x130 and +0x138 are separate `f64` values. The next is a
`UsdcNtl`, also seen twice in the sibling `pvs`. The final six fields are
independent booleans. The two words at +0xa8 form a `BucketGuard`, with a
nonzero period first in memory and the bucket index first on the wire.

## Independent observations

[types.tsv](types.tsv) gives every load and pair of calls in field order.
[proof.json](proof.json) records the full FDE sizes and body hashes, branch
targets, literal addresses and RELATIVE slots checked here. After full-file
authentication, [image.py](image.py) removes the FDE starting at
`0x37146b0` and blanks its range in the transient image before any
instruction decoding. Access to that range fails. No observation or
prediction here uses that visitor, previous matches for it or its operands.

* `0x269a247` captures +0x670 in stack +0x168, the ninth pointer relative
  to +0x128. Both Exchange writers pass the same source offset at
  `0x5480c3b` and `0x5481beb` to `0x5674790`. This writer has the key
  `blp` and count 22 for both map and sequence. [writer.py](writer.py)
  groups its loads by value call and binds key bytes and lengths, including
  the five keys emitted inside another function.
* `0x332c430` dispatches Locus field 8 at `0x332d33a`. Its duplicate branch
  spells `blp` and its value branch calls `0x3309630`. The length error
  descriptor at `0x64627a0` spells `struct BolePool with 22 elements`.
  [reader.py](reader.py) binds all 22 jump targets to their duplicate
  names and ordinary payload decoders. It checks a 0x150-byte success copy
  and 27 consecutive stores spanning +0xa8 through +0x14d in **each** of
  the map and sequence packing blocks. The last two bytes of the 0x150-byte
  object have no independent semantic assignment.
* The decoder's diagnostic arguments lead through a formatter method at
  offset +24. The five `expecting` arrays in the proof list the GOT slot,
  reader, error helper, descriptor load, descriptor, dynamic dispatch,
  formatter and bounded literal in that order. In particular the two
  eight-byte unsigned types have different diagnostics even though their
  serializers use a common unsigned encoding.
* Two other linked decoder instances at `0x1b1c130` and `0x495bae0` have
  raw agreement of 15,769 and 15,691 bytes with the 16,670-byte main
  instance. The proof retains all raw mismatch positions. Normalizing
  270 four-byte RIP references or external relative branches per body
  gives 16,670 matching positions including those normalized bytes.
  This comparison only relates existing decoders. The named checks and
  Rust offsets below use no such mask.

| Offset in hex | Wire fields | Independent type and order evidence |
| --- | --- | --- |
| 0 | b | A `BackstopLiquidator`. Writer `0x537f140` tests the leading word before using the +8 float. Reader `0x2f404c0` maps nil to tag 0 and stores tag 1 plus payload after `0x46f3cb0`, which decodes an f64 and can report `invalid Duration`. This supports `Option<Duration>` at b.e. The b.er carrier starts at +0x10. |
| 58 | r | `Reserves` has its collection at +0, unsigned p at +0x20 and boolean u at +0x28. |
| 88 | u | Collection source passed to `0x5677e30`. Inner key and value types remain outside this proof. |
| a8, b0 | bog | `BucketGuard.bucket_millis` goes through `0x64e2588` expecting `a nonzero u64`. `last_bucket` goes through `0x64e2580` expecting `u64`. Writer `0x5617020` emits last_bucket from +8 then bucket_millis from +0. The map reader uses zero during accumulation and supplies 3,000 for an absent period. |
| b8, c8, d8, e8 | pmdl, pml, ubgl, ubul | Four `BucketLimits`. Each has nonzero m at +0 and usize n at +8. Writer `0x5184630` skips a zero n. |
| f8 | uobc | `BucketCounter` has usize n and `Time` starting at +8. `0x5184a30` checks three dwords against the default, including date word 0xf6401a. |
| 110, 118 | pmmt, pmmu | `0x330a801` and `0x330a860` use GOT `0x64dfeb0` expecting `usize`. Map defaults are 10 and 100,000. The destinations are separate qwords. |
| 120, 128 | pmv, pma | `ScaledVlm` reads u64. `UsdcNtli` has an i64 diagnostic for NtliPriv and a writer with the signed 0xd3 path. |
| 130, 138 | p, n | `movsd` in both directions, direct `0x64e2228` expecting `f64`, and `0x4e380c0` emits 0xcb plus the byte-swapped bits. Missing-field errors exist for both. There is no local option tag in this pair. |
| 140 | mbs | The `UsdcNtl` call at `0x3309fc4` uses `0x2f59a60`. Its inner reader has a u64 diagnostic for NtlPriv and rejects negative i64 via `0x41fb020`. The writer has the unsigned 0xcf path. |
| 148–14d | dp, du, o, os, e, bwo | All six use `0x37ce740` and thus the `a boolean` diagnostic. The map path masks each payload with 1 and stores one byte each. The dword load for e at `0x5674a40` goes to `0x56783a0`, which only uses the low byte for the 0xc2/0xc3 tag. |

## Sibling evidence and limits

[pvs.py](pvs.py) follows the same launcher and independently ties nine
primitive and three guard entries to their writer load, decoder arm, key
and exact descriptor. The table address is specific to that use.

| Exchange slots | Type | Table | Visitor |
| --- | --- | --- | --- |
| 4, 5, 14 | BucketGuard | `0x644b370` | `0x46f4560` |
| 12, 25 | f64 | `0x644b488` | `0x1419900` |
| 17 | u64 | `0x644b500` | `0x14199b0` |
| 23, 38, 46, 50 | bool | `0x644b5c8` | `0x1419d40` |
| 24, 55 | usize | `0x644b5f0` | `0x14199b0` |

Slot 27 separately binds the capture +0x4240 to `ParentVaultState`.
`0x269a445` saves it at stack +0x278 and `0x2b7f88a` recovers it at
capture +0x150. The pair starts at +0x1b8 with table `0x644b640`.
The [earlier compact path](../RE-009-node115-compact-pvs/) has another
descriptor at `0x64a84d0`. Both have size 16, alignment 8 and the same
method pair. The sibling visitor `0x35c31a0` uses table `0x6465368` for
each qword. Its visitor `0x46f5490` builds children with `0x64828c8`
and `0x6484b28`, respectively eight and zero bytes.

The writer `0x5b065e0` emits mptc then ptc from +0 and +8. For both
keys and both positional reads the decoder `0x31a1270` uses the same
seven-byte `UsdcNtl` name at `0x7db4cd` and the identical reader as
mbs. This is direct evidence for a repeated typed wrapper. Duplicate
descriptors and shared methods leave the exact table addresses chosen
by another compilation unit unresolved. No address in this table is
asserted to occur in the excluded visitor.

## Rust layout and controls

[layout.rs](layout.rs) is a layout hypothesis in wire declaration order
using rustc 1.95.0, x86_64-unknown-linux-gnu, LLVM 22.1.2 and locked
chrono 0.4.38. It exports only compiler-generated size, alignment and
offset arrays without representation attributes. [capture.py](capture.py)
reads those arrays from the relocatable object. It does not run the probe.
The collection carriers and the opaque 72-byte b.er index are assumptions.
The specific chrono implementation and nominal Rust types are plausible
models of the observed layout and Serde contracts. Matching them does
not establish the exact upstream source, crate graph or business rules.
Existing wire projections such as `named_checkpoint_typed/fees.rs` use
u64 for pmmt and pmmu. That still fits their ordinary x86-64 wire values.

The typed model gets 22/22 offsets and size 336. Using three ordinary
dwords for the timestamp retains 15/22 at the same size. Using a pair
of unconstrained u64s for bog retains 10/22. Adding explicit options for
p, n and mbs gives size 360 and 0/22. Replacing the booleans with bytes
or several numeric types with ordinary words still gives 22/22, so the
diagnostics and sibling checks are needed. [controls.json](controls.json)
retains these results and all 71 rejected changes, including one source
and one key mutation per field, swapped diagnostic descriptors, wrong
wire tags and a same-method substitution for the usize table. The
unmodified observations must reproduce after every test batch.

## Reproduction

From the checkout root, use Python 3 with Capstone 5.0.7. For a full
offline rebuild use Linux x86-64 with the Rust toolchain above and the
locked dependencies already cached. Choose an empty scratch directory.

```sh
p=research/work-items/RE-009-i3910-fieldtypes43
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum -c "$p/INPUTS.sha256"
python3 -B "$p/verify.py"
d=$(mktemp -d)
bash "$p/build.sh" "$d"
python3 -B "$p/capture.py" "$d/layout.o"
```

[replay.log](replay.log) records the static comparison, [build.log](build.log)
the compiler invocation result and [repeat.log](repeat.log) an independent
clean build and replay. The linked sibling and decoder findings refine the
[launcher](../RE-009-i3910-rayon41/), [checkpoint field](../RE-009-node115-abci-fees-checkpoint/)
and [Exchange reader](../RE-010-node115-exchange-readers/) evidence.
This packet measures neither runtime behavior nor whole-ELF identity.
