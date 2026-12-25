# RE-009 · #11359 · Low-word P dispatch in checkpoint slot 32

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The P visitor 0x4719570 uses index 0x4d for a first word below 0x14.
Descriptor 0x6493f88 points back to the same 240 bytes at offset zero.
Its visitor 0x46f4cc0 subtracts two and selects index 1 on borrow. The
18 entries at 0x7d92e4 therefore receive 20 low-word inputs. For the
two independent levels the discriminants go to P child 155 and inner
child 38. The explicit outer tag 0x61 arrives at the same P arm but
would exceed the second table. The compact reader rejects it.

## Inner projections

The dispatch record in `oracle.json` gives child, byte offset and
descriptor for every staged item. In the last tuple the second value
is the logical discriminant instead of an offset. Selector 2 supplies
child 0. Selectors 0, 1 and 3 share children 1–9. The first dword also
selects the optional word at 8. All three cases share an optional
96-byte field at 88. Visitor 0x4512f70 treats a capacity of 2^63 as
absent and otherwise calls 0x44eae50 for four strings.

Selector 10 sends an address and a 40-byte field to children 19 and
20. The latter visits a four-way ordinal, a word and an optional
buffer. Selector 16 interleaves four dword-selected options with three
zero-sentinel words. The reader preserves the collector order, including
fields that precede lower physical offsets. The remaining cases and
their widths are bound by the same dispatch trace.

## Offline reproduction

From the repository root with the earlier VTG dependencies and pinned
artifact available, run the following commands on Linux.

```sh
python3 -B research/work-items/RE-009-node115-vtg-inline-choice/replay.py
cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml
```

The interpreter reads the ELF as data. A staging pass intercepts the
sparse helpers and reads the inline loop's visits. A separate pass
interprets the writers from P creation through the inner fields. The
evidence binds 45 exercised bodies, 429 inputs and 24 repeated or mixed
sequences. This includes 128 presence masks for each of selectors 0,
1 and 16. Changes to the fixtures are checked by comparing the entire
serialized oracle. A separate Rust test rejects missing or repeated
allocation identifiers, an unknown ordinal and the spare tag.

Both candidates and map keys are compared by encoded reduction tree
and digest. `checkpoint_vtg.rs` checks that the 80 original indices
with recorded P examples and the subsequent 34 indices cover 0–113
without a gap. The older unavailable-case assertions for 0 and 0x13
are replaced with positive replay. The original failures and Linux
totals are in `offline.log`. Coverage of every table index does not
prove every value, a live checkpoint root or executable identity.
