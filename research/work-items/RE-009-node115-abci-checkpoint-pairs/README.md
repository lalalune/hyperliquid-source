# RE-009 #3923 · Typed checkpoint map rows and both serialization paths

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `7f21f18d2f99514a8d8d5c84635931ecb883bada` plus the
[four checkpoint field witnesses](../RE-009-node115-abci-checkpoint-fields/).
All addresses are ELF virtual addresses. This packet adds no registrations
or progress claims.

## Question and result

Can the checkpoint fields and their immediate and buffered key/value
serializers be compiled together with real map types? The parent packet
used a vector and six unobserved words for the paid sequence. The
[dependency reconstruction](../RE-002-i3929-rmp-map-seqs/) in commit
`7aa1fb99e0` compared the high sequences with layout substitutes.
Here [maps.rs](maps.rs) uses `indexmap` 2.14.2 and
`indexmap::map::serde_seq` for `pgp` and `er`. The same workspace
supplies the named user and token keys and the actual sparse value fields.

All five `collect_seq` FDEs agree with complete compiler STT_FUNCs
outside their recorded relocation fields. The two builds used published
dependencies without source patches. One high-caller value method has
a separate codegen qualification below.

| Call site | Sequence | Field | Raw | Fixed | Key/value, immediate | Key/value, buffered |
|---|---|---|---:|---:|---|---|
| 0x2ce7d6e | 0x22283f0 | pgp | 1,865/1,955 | 1,851/1,851 | 0x2297f40 / 0x2bae5b0 | 0x22962a0 / 0x2bae250 |
| 0x2bbb9b4 | 0x223a070 | er | 1,867/1,957 | 1,853/1,853 | 0x2294b80 / 0x2bbb0b0 | 0x2295560 / 0x2bbb250 |
| 0x56767be | 0x5290590 | pgp | 2,033/2,125 | 2,017/2,017 | 0x531fe80 / 0x547a880 | 0x5320910 / 0x547aa70 |
| 0x537f224 | 0x52a53b0 | er | 1,945/2,038 | 1,930/1,930 | 0x5321a20 / 0x537ebf0 | 0x5323e50 / 0x537e940 |
| 0x5677f49 | 0x52ce4c0 | u | 2,223/2,320 | 2,208/2,208 | 0x531fe80 / 0x548dce0 | 0x5320910 / 0x548e200 |

The aggregate is 9,933/10,395 raw and 9,859/9,859 fixed bytes. The
generic sequences are library code specialized by the Rust types. The
field order, default omissions and value serializer layouts distinguish
the application records. Existing ABCI, fee and dependency windows retain
their ownership. Sharing a serializer body alone does not identify a caller.

## Observations and reconstruction

* The `pt` fields at 0x2ce7b40 and 0x5676590 pass their `pgp` at +64.
  Both loops read the row pointer and count at +8 and +16. The high
  writer scales by 64 at 0x529065c, advances by 64 at 0x52906ad and
  passes row+40 at 0x52906ba. The value starts at row+0. Its four words
  at +0/+8/+16/+24 serialize under `w u C P`, skipping zero. The first
  two call unsigned writers, the last two signed writers. The two
  [previous](../RE-004-node115-fee-skip-zero-quad-rmp/)
  [quad witnesses](../RE-004-node115-fee-owned-vec-rmp-2/) identify
  that shape independently. The `pt → pgp` caller supplies its context.
* The `blp` field at 0x5674790 calls 0x5678fb0 for `b`, which tail-calls
  0x537f140. The latter omits `e` when the duration is absent and `er`
  when the map has zero length. It passes record+16 to 0x52a53b0.
  The sibling 0x2bbb8d0 calls 0x223a070. Each `er` row has stride 48,
  key at +40 and value at +0. The [parameter record](params/src/lib.rs)
  uses two optional nonzero words at +16/+24 for `p P` and a tagged
  optional word at +0/+8 for `c`. Missing fields are omitted. A present
  zero `c` is emitted. This connects the [stock parameter writers](../RE-009-node115-abci-pc-stock-rmp/)
  and the two high copies to the `er` map.
* `blp.u` passes +0x88 to 0x5677e30 and then 0x52ce4c0. The user
  state emits a nondefault `o` counter before `t`. The counter at
  0x5184a30 skips zero `n` and the default timestamp `t`. At 0x5184a54
  the date constant is 0xf6401a and the time words are compared with zero.
  The limits at 0x5184630 skip zero `n` but keep `m`. The model also
  reflects the separate reserve writer at 0x5a0a380, where the literals
  at 0x93a41b, 0x93a6fe and 0x93a3e7 select optional boolean `u`, word
  `p` and map `t`. No reserve-body comparison is claimed here.
* User keys serialize through the 20-byte address wrapper, with
  `to_hex_raw` reached at 0x2eabb50. Token keys use an unsigned word.
  An early bare-address probe produced 405 bytes versus 357 for each
  key helper. Its forced-bytes path attempted hex conversion before
  declining the byte-only serializer. A named user newtype preserves
  the early rejection and matches both helpers. A token newtype also
  resolves a same-length immediate-key mismatch.
* Lengths fitting u32 can write the array header immediately. The other
  path allocates 128 bytes and buffers tuples, with a checked increment
  at rmp-serde `src/encode.rs` line 525 column 17. The two source paths
  have different prefixes. Only suffixes, line and column are bound.
  The compiler and node use the same nested two-element tuple shape.

## Comparison and limits

[rebuild.py](rebuild.py) assembles the surrounding probe from the earlier
packet and replaces the two layout witnesses. The L1Map iterator moves
to the helper crate. [buckets.rs](buckets.rs) supplies default checks.
The flattened context exercises shared unknown-length serialization.
Each fresh root builds a 16-unit release and an 8-unit application
release with dependencies kept at 16 units. Both use optimization level
3, ThinLTO, overflow checks and `-Csave-temps`. These are reproduction
settings. The exact original flags and source types remain inferred.

[check_pairs.py](check_pairs.py) verifies all four original outer
compiler bodies, literal and helper roles, and placed unwind frames in
both configurations. It follows the object symbols into the nested
methods. For the five sequences it checks all 134 operands against
the decoded ELF, resolving indirect slots via RELATIVE addends. The
masks are exclusively four-byte PC32, PLT32 or GOTPCREL RELA fields
with addend −4. The 32-byte CIE and 84-byte FDE agree after placement
of the indirect personality reference, CIE distance, initial PC and
LSDA address. The complete LSDA call-site data agree raw for 75 or
81 bytes, excluding trailing zero alignment. Each key and value method
is compared separately, including the scalar call roles and named keys.
One-bit changes at a fixed position fail the comparison. Perturbing each
key/value call displacement passes masking and fails destination equality.

[pairs.json](pairs.json) retains all 32 comparisons of 31 distinct
addresses. The 8-unit build emits **411 bytes** for the immediate
backstop parameter value, while 0x537ebf0 has **403 bytes**. The 16-unit
build matches 0x537ebf0 and 0x2bbb0b0 with the same 403-byte function.
Both profiles emit the 680-byte buffered form. The differing branch
layout is preserved as a negative result. This evidence establishes
neither a single link layout nor whole-program identity. The generic
map selection, business names, transitive helper bodies, allocation
failure behaviour and container internals beyond the observed row
geometry remain open. A next test is to reproduce the 403-byte
immediate method and 2,038-byte parent together in one profile.

## Reproduce

Run from the repository root on Linux x86-64 with [the recorded tools](versions.log),
a fresh output directory and the locked Cargo dependencies cached. Cargo
is offline. The node is only read as data. The authored Rust tests exercise
all 16 payment masks and eight parameter masks, typed map insertion and
replacement order, layout and stride, short writes, default omissions,
compact and named output, and explicit unknown-length serialization.
The unknown-length test uses `serialize_seq(None)` to exercise buffering
without constructing a map larger than u32.

```sh
d=research/work-items/RE-009-node115-abci-checkpoint-pairs
python3 -B "$d/rebuild.py" work/abci-checkpoint-pairs
python3 -B "$d/check_pairs.py" work/abci-checkpoint-pairs >work/abci-checkpoint-pairs.log
cmp "$d/offline.log" work/abci-checkpoint-pairs.log
python3 -B tests/test_abci_checkpoint_pairs_115.py -v
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The first capture used `--save`. [offline.log](offline.log) and
[test.log](test.log) show the measured results.
