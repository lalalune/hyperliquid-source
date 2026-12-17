# RE-009 #3923 · Exchange map fields and scheduled cancellation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ABCI upper partition. Source baseline `eee9c3eca8`.
The [wave 2 audit](../RE-009-i3923-abci-l1map-serializers-wave2/rule-h-dups.json)
withdrew the three map fields because their shared masked templates hid different
destinations. This build compiles three typed field functions and two value writers in one ELF.
None uses a prior body or a placed operand.

## Observations

All addresses are native VAs. Both Exchange writers (`0x5480950` and
`0x5481900`) reach the following complete FDEs.

| Exchange call sites | Parent and call site | Field FDE | Key bytes | Sequence |
|---|---|---|---|---|
| 0x5480b7a, 0x5481b2a | 0x56795d0 at 0x5679911 | 0x5674390..0x56744a8 | extra_destination_fractions at 0x928fc9 | 0x52c45b0 |
| 0x5480d3a, 0x5481cea | 0x5677a50 at 0x5677ca0 | 0x5679bf0..0x5679d08 | uts at 0x92926e | 0x528b320 |
| 0x54810f9, 0x54820a9 | direct | 0x5673cd0..0x5673dfa | user_to_scheduled_cancel at 0x929716 | 0x52d03a0 |

All three test the serializer's map flag, write the key via `0x57cf860` when
set, then select tree or ring iteration with 32-, 32- and 48-byte rows respectively.
All three sequence implementations call the two address tuple serializers
at `0x531fe80` and `0x5320910`. These pass input width 20, output width
42 and a cleared flag to the hex formatter. The [earlier address
analysis](../RE-009-node115-rmp-pmi-slot-compare/README.md) supports
the lowercase 0x-prefixed spelling.

The first sequence loads a double into XMM0 and calls `0x4e380c0` at
`0x52c4ac3`. The second loads the value word at `0x528b539` and has
two unsigned value paths through `0x57d00b0` and `0x57cfd20`.
The byte fallback loops also use unsigned encoders. Counting these
alone would misclassify the double writer. The verifier checks the
double call and distinguishes one versus two unsigned calls per path.

The last sequence calls two serializers at 0x4d935f0 and 0x4d933e0.
Each counts the nonzero word at offset zero and nonzero dword at +8,
then writes time before number. The direct path references one-byte keys
t (0x916818) and n (0x9160e2). The buffered path emits the keys inline.
The two paths reach collect_str at 0x5307510 and 0x5307170 and use
different unsigned writers. `Option<NaiveDateTime>` and `Option<NonZeroU64>`
reproduce both zero niches. These are type hypotheses. Tests cover all four
presence combinations, including the empty map.

## Comparison

The [probe](probe/src/main.rs) instantiates the three field functions with
the in-tree wave 12 L1Map iterator and real rmp-serde collect_seq.
Its three-field outer struct exists to instantiate all three fields and is
excluded from comparison. Address, f64 and u64 are inferred wire types.
The meaning of uts and the original Rust domain types are open.

[records.json](records.json) binds the functions, FDEs and helper edges.
Each field STT_FUNC has exactly three four-byte fields.
At +0x21 the compiler PC32 references the key via a section addend.
At +0x37 and +0x108 (+0x11a for cancellation) the PLT32 calls resolve to write_str and collect_seq.
Check S+A+4 against decoded instruction endpoints in the linked probe,
then decode native RIP LEA and direct calls independently. Resolve the
literal bytes and inspect the three sequence trees. The marker converter
is raw-equal at `0x57d0b20`. Both key swaps and sequence swaps still pass
a masked comparison. The strict check rejects 50 same-kind swaps across
the two images, plus all 3,454 single-byte mutations. The two value writers
have eight fields apiece, including four reserve calls in the buffered
path. records.json retains every mask, symbol, addend and both destinations.

| Function VA | Raw equal | Equal outside RELA |
|---|---:|---:|
| 0x5674390 | 271/280 | 268/268 |
| 0x5679bf0 | 270/280 | 268/268 |
| 0x5673cd0 | 288/298 | 286/286 |
| 0x4d935f0 | 324/351 | 319/319 |
| 0x4d933e0 | 493/518 | 486/486 |
| Total | 1,646/1,727 | 1,627/1,627 |

All five full functions match outside RELA. None is raw-equal or
unmatched. The count excludes helpers.
The sequence bodies have different inlining and sizes. Formatter internals,
unwind identity, data placement and whole-component closure remain open.
The next question is how the buffered floating-point path inlines tuple
element two at `0x5321240`. No gate change.

## Reproduce

Use Python 3.12 with pyelftools 0.33 and Capstone 5.0.7, Rust 1.95.0,
Cargo and a C toolchain for jemalloc. Edition 2021, checked overflow,
ThinLTO, opt-level 3, 16 codegen units, tikv-jemallocator 0.6.0.
The [offline log](offline.log) includes two empty-home builds with
`--emit-relocs`, path remapping and separate target directories.
The tests run only reconstructed Rust and static checks.

```sh
p=research/work-items/RE-009-node115-abci-high-exchange-maps
python3 -B "$p/verify.py"
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/test-maps" cargo test --offline --locked --manifest-path "$p/probe/Cargo.toml"
python3 -m unittest -v tests.test_abci_high_exchange_maps_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
