# RE-008 #3928 · Partial: pretty JSON writers of the node's state maps and row queues

Target: Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question: which value types and which module structure make published serde_json 1.0.154 `PrettyFormatter` code over
`&mut Vec<u8>` equal to the uncompared map and queue writers of the node? This continues
[RE-008-node115-pretty-state-writers](../RE-008-node115-pretty-state-writers/README.md), which lists several of them as near misses.

## Result

**16 functions, 31,994 bytes are equal to #115 outside relocation fields.** They come from seven compiled bodies in one build. None was
registered before. Extents, relocations and operand counts are in [census.json](census.json); the bodies are in [bodies.bin](bodies.bin).

| start | bytes | body | caller seen in the target |
| --- | ---: | --- | --- |
| 0x45f70d0, 0x5042f80 | 2,846 | `collect_seq` of the map 20-byte address to `(u64 newtype, "technical" or "treasury")` | map entries 0x4669920, 0x507af50 |
| 0x2543870, 0x45f3670 | 2,823 | `collect_seq` of the map 20-byte address to `StakingLink` (three tagged addresses) | 0x25a50d0, 0x4658490, key `user_to_staking_link2` |
| 0x2596910, 0x25a7080, 0x506e410, 0x507e660 | 1,878 | `serialize_entry::<str, VecDeque<u64 newtype>>` | `SpotQuoteTracker` 0x2bb12b0 and 0x4d7a760, others |
| 0x501c570, 0x505b1f0 | 1,872 | `collect_seq` of the map u64 newtype to i64 newtype | map entries 0x5095270, 0x506f370 |
| 0x25a77e0, 0x5068e90 | 1,695 | `serialize_entry::<str, VecDeque<192-byte record>>` | `serialize_field` 0x2a1b200, 0x5671a30 |
| 0x2598230, 0x5093f30 | 1,682 | `serialize_entry::<str, _>` of a queue of 32-byte records behind its own writer | `Level` 0x23ffcc0, 0x24000f0, 0x51905a0, 0x5190f00 |
| 0x25fb0f0, 0x50f58a0 | 1,323 | row loop over `(time, 64-byte record)`, 80-byte rows | queue entries 0x25b05c0, 0x50885a0 |

The build also reproduces the row loops over `(time, OraclePxs)`, 0x25fabc0 and 0x50f4e10 (1,323 bytes). Another packet registered them
first ([RE-008-i3912-pretty-oracle-rows](../RE-008-i3912-pretty-oracle-rows/)), so they are not counted here.

## Method

[harness](harness) is an independently written crate (MIT) over the serde, serde_json and itoa sources already in this repository;
[build.sh](build.sh) builds it once with four codegen units. It has only value types and roots: each writer is the published generic code.
rustc places an instance in the unit of its self type's module and then merges the smallest units, so module sizes decide what is
inlined. What the matches needed:

* A large module of value types ([records.rs](harness/src/records.rs), thirty `Wide` records). The u64, i64 and address writers
  then live in another unit than the generic writers and are inlined late, after the caller was simplified.
* The two tagged types in a small module ([tags.rs](harness/src/tags.rs)). Its unit is merged with the generic writers and the tag `match`
  is inlined early.
* A second tagged record (`Tagged`) with 0, 1 and 2 fields. Then `serialize_struct_variant` and `end` stay separate functions and the
  field count stays an argument.
* Hex writers of 20 and 32 bytes together, so that the buffer and value lengths stay arguments of `serialize_raw` (0x2a and 0x14).
* `alloc::vec` as a unit of its own ([filler.rs](harness/src/filler.rs)), as in the previous packet.

## Controls

* Negative, tagged types in the large module: the address-to-link map is 1,886 bytes, with the enum writer separate (target 2,823).
* Negative, without `Tagged`: 3,384 bytes, `serialize_struct_variant` is inlined. With one-field variants only: 2,823 bytes but
  4 instructions differ, the field count 1 is no argument.
* Negative, without the 32-byte hex writer: the address-to-pair map is 2,830 bytes, the lengths are folded into `serialize_raw`.
* Negative, `VecDeque<32-byte record>` instead of the queue that passes `iter()`: 0x2598230 does not match.
* Three codegen units instead of four: only the three map writers match (6 of 16 functions).
* Corruption: `census.py --verify` flips one unmasked byte of every body and requires the comparison to fail.
* Boundary: every extent is a complete `.eh_frame` range and the equal-length `STT_FUNC` of the compiled object.
* Operands: called functions are unwind-table starts; strings, constants, jump tables and relocated data are compared.
* Two clean builds in different directories reproduce all bodies ([offline.log](offline.log)).

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside relocation fields, the variant names `Requested`, `TradingUser`, `StakingUser`,
  `technical`, `treasury`, the keys `staking_user` and `trading_user`, and the callers in the table.
* Inferred: the types. `Fund`, `Queue`, `N64`, `I64` and `Time` are my names. A record written by a separate function shows only
  its size.
* Several targets share one body. The four 1,878-byte entries call four different u64 decimal writers (0x2caca90, 0x243c060, 0x595a3b0,
  0x4dfe400, one each), so they are instances for different element types or crates; the harness has one of them.
* Not checked: LSDA contents, vtable entries, which of several equal callees a call reaches. Relocation fields are masked;
  their values were not produced by a link.
* `Wide`, `Tagged` and the unit count reproduce how LLVM saw this code. They do not state the node's own modules or settings.
* Attribution: generic instances of published crates, credited to `foundation` with `vendored-crates` as dependency.
* Still open: 0x25a50d0 and 0x4658490, the struct around the link map (929 of 913 bytes, the iterator is built in another order),
  0x460c480 (2,745 of 2,729), 0x258da70 and 0x5065d40 (1,661 of 1,653).

No gate is changed.

## Reproduce

```sh
p=research/work-items/RE-008-node115-pretty-state-rows
d=$(mktemp -d); bash $p/build.sh $d            # rustc 1.95.0, offline, locked; under a minute
python3 -B $p/census.py --verify --rebuild $d
python3 tools/run_tests.py --only tests/test_node115_pretty_state_rows.py
```

Static analysis only; the captured node was never executed.
