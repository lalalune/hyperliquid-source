# RE-001 #3929: BTreeMap clones for five record layouts, six functions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. All addresses are ELF
virtual addresses. Static analysis only: nothing from the node is executed, no gate is requested.

## Result

`<BTreeMap<K, V> as Clone>::clone::clone_subtree` for five layouts. One [harness](harness) with 4 codegen units gives
all six functions, 8,794 bytes, equal outside their relocation fields:

| FDE | Bytes | Key | Value |
| --- | --- | --- | --- |
| 0x246b5e0, 0x52363f0 | 1,708 each | 16 bytes, copied whole | 56: small map of 20-byte keys to 24 bytes, three words |
| 0x520e000 | 1,519 | zero-sized | 40: small set of pairs of maps, a flag |
| 0x5212d90 | 1,613 | u64 | 32: optional; vector of 24-byte items, one word |
| 0x5235f60 | 1,166 | u64 | 72: 48 bytes copied whole, two words, one floating-point number |
| 0x52180c0 | 1,080 | 20 bytes | 2: enum of at least three variants, each with a two-valued byte |

"Small map" is an enum of a ring of pairs and a B-tree map, tagged in the ring capacity, as in the earlier packets.

## What the bodies decide

rustc clones fields in declaration order and places them by alignment, size and spare values (niches). Both orders are
visible, so these bodies say more than the size of a record:

- 0x246b5e0: the word at 0x30 is cloned before the two words at 0x20. With three equal words the function has the
  same length and differs in two store positions. It matches when the two words have a spare value (`NonZeroU64` here), which
  moves them in front of a word declared earlier.
- 0x520e000: the flag at 0x20 is cloned before the set at 0, so it is declared first. The other order gives 1,507 bytes.
- 0x5212d90: the word at 0x18 is read before the vector is cloned, and the items are cloned in a loop, not with one
  `memcpy`: they are `Clone` but not `Copy`.
- 0x5235f60 and 0x52180c0: rustc reduces the derived clone of a type without parameters to one copy. These bodies copy
  field by field, which the harness gets from a type with parameters. The node may have another reason for it.
- 0x52180c0: the second byte is masked with 1 after a load without a value range; a plain `(u8, bool)` value has no
  mask. A match on three variants gives it, two variants do not.

Names are stand-ins, and so is every split of plain bytes that the bodies do not show.

## Not matched

0x521ff50 (1,288 bytes, 88-byte value: 20-byte key-like field, word and flag, three words, word with three flags, word)
is 1,290 bytes in the best variant, with other registers and stack slots. 0x5233ae0, 0x5234050, 0x5211940 and 0x520fa90 are
the same generic function for larger records and remain open.

## Reproduce

```
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-btree-clone-layouts/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-btree-clone-layouts/check.py --out work/clone-layouts
python3 -B -m unittest tests.test_residual_unit_sweep_115
```

rustc 1.95.0, opt-level 3, overflow checks, thin LTO. The checker, its controls and its limits are those of
[RE-001-node115-unit-sweep](../RE-001-node115-unit-sweep/); [offline.log](offline.log) is a second build in a new
directory. Callee fields are bound from #115 and checked for one-to-one consistency; link placement is not predicted.
