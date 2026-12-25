# RE-009 · Archive height and transaction-location writers

Storage #3910, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparisons only. All addresses refer to this image except the
explicit local offsets in the compiler evidence.

## What changed

One compiled Rust library now satisfies the four outstanding immediate
calls from these two [writer-reference](../RE-009-i3910-writer-reference/)
rows. Both rows retain their exact unplaced hashes and all 75 previous
successful fields. [records.json](records.json) contains just these two
new rows for the unchanged [storage checker](../RE-009-i3910-storage-reference-check/).
The prior table, helper ownership and window inventory stay intact.

| Node FDE | Bytes | Prior | Current | Changed operand offsets |
| --- | ---: | ---: | ---: | --- |
| `0x57c49f0` block hash → height | 1,840 | 36/39 | 39/39 | `+0x3df`, `+0x574` to `0x57d00b0` and `+0x5d3` to `0x58287c0` |
| `0x57c5120` transaction hash → place | 1,967 | 39/40 | 40/40 | `+0x61e` to `0x58287c0` |

Each pair of disputed calls goes to one real definition in a single
LLD link. The two height serialization sites reach the same 405-byte
`rmp::encode::uint::write_uint<&mut rmp_serde::encode::FallibleWriter>`.
The two stores reach the same 373-byte single-threaded RocksDB
`DBCommon::write`. The previous profile called 788 and 370-byte variants.

## Compiler evidence

[build.sh](build.sh) uses the pinned writer's unchanged `forward.py`
and `clock.sh`, its typed `library … local` construction, chrono 0.4.38,
and the two locked offline graphs from
[archive-cross](../RE-009-i3910-archive-cross/). Rust 1.95.0, x86-64 GNU,
edition 2021, optimization 3, overflow checks on, v0 symbols, ThinLTO
and 39 codegen units for the final static library retain both 1,438-byte
tracker specializations. The historical 24-unit negative in the prior
packet still stands. Its trackers were 1,380 bytes.

[codec.sh](codec.sh) builds vendored rmp 0.8.14 and rmp-serde 1.3.0
with 16 codegen units and linker-plugin LTO. The sole source change is
`#[inline]` on the private `write_marker` in a scratch copy of
`src/encode/mod.rs`. This is a code generation experiment. The exact
compiler flags, crate boundaries and attributes used to build the
captured node are unknown. Both negative controls use the same graph,
flags and 39-unit construction.

| Scratch rmp variant | Called unsigned writer | DB writer | Root fields |
| --- | ---: | ---: | ---: |
| [Unchanged](original.json) | 788 | 373 | 77/79 |
| [Only `#[inline(never)]` on `write_u8`](byte.json) | 409 | 373 | 77/79 |
| [Only `#[inline]` on `write_marker`](records.json) | 405 | 373 | 79/79 |

[link.sh](link.sh) links the compiler's extracted Rust ET_REL members
together with the two hash-row roots retained. The resulting inspection
ELF uses LLD 22.1.2, `--no-relax` and `--emit-relocs`. External
native symbols may remain undefined. [collect.py](collect.py) checks
the actual emitted calls and GOT/PLT bindings with
[index-reference](../RE-009-i3910-index-reference/)'s ELF reader.
[links.json](links.json) records the ELF digest, member hashes,
symbols, relocation types, addends and physical and masked callee hashes.
[object.bin](object.bin) and [linked.bin](linked.bin) concatenate both
roots then the two called functions in the order above. The checker
reconstructs every linker field and compares all 4,585 bytes. It also
requires the four disputed calls to name the actual child instances by
symbol, linked VA, length and both hashes.

## Predicting the two withheld bodies

The usual classifier observes node destinations. Its placed-body
output is discarded. [place.py](place.py) receives compiler bytes,
start and size, compiler field inventories and linked symbols. The input
rows exclude node destinations and class labels. Both complete node
FDEs are overwritten with 0xcc before searching and reads overlapping
either are refused. This is a disjoint replay on an already investigated
release. The source and witness choices were informed by that research.

Every one of the 79 relocation slots starts as four zero bytes with
RELA addend −4, kind PLT32 or GOTPCREL. The predictor writes signed
`address − (start + offset + 4)` only there. [predictions.json](predictions.json)
gives the rule and address for each field. [placed.bin](placed.bin)
is the generated result. All 3,807 bytes agree with #115, SHA-256
`99d9a5064256694954e2a61d227bfda4a39c57207ca37e03c5c0fa5d6cdc24aa`.

* The 51 symbol references use imports, PLT stubs and unique native
  GOT slots. Twelve code operands have unique matching function bodies.
* The new 405 and 373-byte calls also each have a unique masked match.
  The three independent calls in `0x4d6d890` at offsets `0x1b6`,
  `0x1fb`, `0x2dc` select the integer function. `0x5828a30+0x46b`
  and `0x5a64aa0+0x499a` select the same database writer.
* Two key constructors at `0x57c4710` and `0x57c4870` agree on the
  concat and drop helpers among 2 and 119 candidates. Three independent
  calls at `0x5828a30+0x311`, `0x57c6530+0x74c` and `0x57d0b70+0x47`
  select one of 77 I/O cleanup copies.
* Each typed journal has 37 candidates at the direct body level.
  The Rust type distinguishes a height from a Place. Only one candidate
  per type calls the corresponding 819 or 712-byte
  [line writer](../RE-009-i3910-archive-lines/) at operand `+0x13d`.
  The helper search uses that packet's unplaced compiler bytes and
  offsets only. Its linked line evidence is separate from this link.
* The two tracker calls depend on a layout assumption. Both have the
  same two eligible targets. The local Place and height monomorphs are
  distinct, 0x5a0 apart. Exactly one common address translation maps
  both local symbols to the observed pair. Removing that assumption
  leaves the assignment ambiguous. The corruption tests reject a
  collapsed pair and a one-byte change in spacing.

## Depth and limits

The unchanged classifier records 28 code and 51 symbol agreements.
Code equality here checks the immediate function outside its own
relocations. The classifier allows a fallback when deeper evidence
fails to disambiguate a body. A symbol agreement does not prove native
implementation equivalence. [children.json](children.json) and
[offline.log](offline.log) therefore retain the separate next level.

* `0x58287c0` has 18/18 fields, including a literal and a Rust location.
* `0x57d00b0` has 3/6 fields. The byte writer and two allocation paths
  match. The 16, 32 and 64-bit helpers differ. At `+0x68`, `+0x92`,
  `+0xd5` the compiler sizes are 393, 391 and 400 versus 402, 397 and
  410 at `0x57d0510`, `0x57d0750` and `0x57d08e0`. The independent
  [integer study](../RE-015-rmp-write-uint-b-115/) describes this family.

The two rows carry no new byte credit. Recursive closure, remaining
writer roots, native archive behavior, unwind metadata, full link
layout and whole-node equivalence remain separate questions.

## Replay

From the repository root with the verified node artifact and Python
dependencies for index-reference installed, run the following.

```bash
p=research/work-items/RE-009-i3910-height-followup
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/check.py"
```

On Linux with rustc 1.95.0 and the archive dependency caches available,
choose a fresh work directory. Omit the second argument to rebuild
the two dependency graphs offline from the locked manifests.

```bash
bash "$p/build.sh" work/height-39 work/archive-cross/proof
python3 -B "$p/check.py" work/height-39/proof
```

[inputs.sha256](inputs.sha256) pins the selected writer table and
inputs. The historical writer list also pins an earlier mutable
storage-reference-check/records.json. The new builder excludes that
single unused comparison table from the historical checks and checks
both original classifier files and all other pins.
[build.log](build.log) records the second offline Linux build on one
low-priority CPU with cached archive-cross dependencies. Two fresh
compilations into separate working directories produced
[byte-identical results](compare.log) across all nine JSON and binary
outputs, including all three profiles. No captured node, generated
library or executable was run. [check.py](check.py) runs the unchanged
checker on previous, current, child and negative rows. Twelve corruptions
fail. Replacing both whole roots by 0x5a before prediction leaves all
predictions unchanged.
