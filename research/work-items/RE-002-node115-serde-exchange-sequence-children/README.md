# RE-002 #3929 and #3919. The 59 calls of two Exchange byte visitors

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. The pinned input list uses
`c46f43fc0e5afb0a7209083e0039c82aabd73194` as its reference revision.

Can one typed Serde visitor explain the element readers of both
`0x185f330` and `0x2fe66b0`, including the HyperEVM state?
[The Rust probe](exchange.rs) retains the actual derived
`Exchange::deserialize` visitor over a copied byte iterator. Its second
form allows inlining into a typed Rust function. All probe outputs are
static libraries and compiler objects. The verifier never runs them.

## What matched

The two parent FDEs each occupy 15,510 bytes. The verifier checks the 59
direct call sites from the [state table](../RE-008-fam-a-order-decoders/state-fields/fields.tsv)
in the upper parent, then reads the same positions in the lower one. The
compiler's first six edges resolve to typed U8 deserializers. The other
53 lead to `SeqDeserializer::next_element_seed` specializations.
The comparison pairs those 59 edges in increasing code order with the
two target sequences. This is an ordering inference. No selection by
best byte score is involved.

| Field | Lower child | Upper child | Older compiler size | Current size in both copies |
| --- | --- | --- | ---: | ---: |
| 8 bridge2 | 0x233dfb0 | 0x3b703a0 | 177 | 177 |
| 26 hlp_start_of_day_account_value | 0x23407c0 | 0x3b71020 | 161 | 150 |
| 31 hyper_evm | 0x2340c30 | 0x3b70460 | 207 | 177 |
| 54 pmi | 0x233e930 | 0x3b6f3d0 | 143 | 153 |
| 58 msc | 0x2340540 | 0x3b6c9e0 | 177 | 177 |

The prior model explains 112 of 118 sites. The current layout from
[the state decoder](../RE-008-fam-a-order-decoders/state/l/src/exchange.rs)
explains all 118. Retaining the
[HyperEvm decoder](../RE-008-alt-state-type-decoders/harness/evm/l/src/node.rs)
in place of its stand-in works in the same compilation. Both paths use
the same vendored Serde 1.0.229, rmp-serde 1.3.0 and alt_u256 sources.
The EVM library does not request its optional JSON dependency. The
existing Exchange offset assertions pass with the EVM decoder.
The build changes only scratch copies. It retains the current
`sizes` assertions and the previous source as a negative control.

Repeated calls reduce to 90 distinct FDEs, 14,334 bytes and 302
four-byte PC32, PLT32 and GOTPCREL fields from the compiler. In every
current variant 13,195 bytes agree directly, including 69 bytes inside
fields. All 13,126 remaining bytes agree. No child is identical directly.
One-bit changes at each of those 13,126 positions and every single field
omission fail. Crossing the two 177-byte record types fails in each
direction at both parents. [Compiler bodies](bodies.bin) are stored
once per distinct byte string with [offsets and comparisons](records.json).
These are overlapping checks of existing bodies. The registry and gates
do not change.

## What still differs

The indirect and direct visitors reproduce the stores at result offsets
`0x10f8`, `0x2790`, `0x2791` and `0x27a1` and the 0xbb8-byte EVM copy
to +0x1108. The read form occupies 0x27a8 bytes. The compact hash
builder's 0x42c8-byte representation is separate. Neither signedness nor
the choice of a 20-byte address wrapper follows uniquely. Using
`Option<u64>` and `Option<Address>` in place of `Option<Ntl>` and
`Option<User>` gives identical child bodies and the same indirect
parent bytes. Other field stand-ins and defaults inherited from the state
decoder remain assumptions.

The old parent has 15,350 bytes. All current variants have 15,430,
still 80 bytes short. No aligned whole-parent score is assigned. The
first differing byte outside the parent's object fields moves from
+10 to +108 when using the current types, and to +546 with the
internal Rust call. The report retains each parent relocation as
offset, kind and addend, including the PC32 addend +12 at offset
11,527 in the current builds. Subsequent work should trace the first
stack slot discrepancy and the priority-tracker default path. Full
referents, field semantics, layout of the live state and exact parent
identity remain open.

## Replay

Use Linux x86-64, rustc 1.95.0, GNU c++filt, Python and Capstone.
[Build inputs](inputs.sha256) pin the source modules. The negative
control reads the old Exchange file from
`d1f5beee7eaf5a56f2bd91792245d850b48e2afa`. With shallow history,
set `LEGACY_EXCHANGE` to that file. The build checks its digest either
way. The script accepts a separate repository root as a second
argument. Use `--root` on the comparator for the same case.

```sh
p=research/work-items/RE-002-node115-serde-exchange-sequence-children
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
for n in 1 2
do
    bash "$p/build.sh" "work/exchange-sequence-$n"
    python3 -B "$p/rebuild.py" "work/exchange-sequence-$n"
done
```

[Offline output](offline.log) records the comparisons. No node or visor
execution or full-scope acceptance is implied.
