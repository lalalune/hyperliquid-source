# RE-002 #11389 (vendored-crates-p20): alloy-hardforks Hardfork impl for &EthereumHardfork

Status: **1 new window (0x5bd4370, 32 B, equal outside relocation fields, 25/32 raw-equal); 0x5bd4390 already
registered (node115-w2-thinlto-5bd4390), its label corrected.** Published-crate code, registered with dependency
`vendored-crates` under component `foundation`; no first-party credit and no gate change.

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static only: the harness is compiled, never run.
Addresses are linked ELF virtual addresses, ends exclusive. Raw commands and outputs: [offline.log](offline.log).

## Observations (offline.log)

- 0x5bd4370..0x5bd4390 (one FDE) loads a pointer from its argument, reads one byte through it and indexes two tables
  with it: lengths at 0x940b88 and string pointers at 0x64be870. The pointer table resolves (R_X86_64_RELATIVE) to
  Frontier, Homestead, Dao, Tangerine, SpuriousDragon, Byzantium, Constantinople, Petersburg, Istanbul, MuirGlacier,
  Berlin, London, ArrowGlacier, GrayGlacier, Paris, Shanghai, Cancun, Prague, Osaka, Bpo1..Bpo5, Amsterdam: the
  variant order of `alloy_hardforks::EthereumHardfork` in 0.4.12.
- Its only reference is the data slot 0x64be6c0. The table at 0x64be690 reads drop none, size 8, align 8, then
  0x5bd4480 (returns a 16-byte constant: `Any::type_id`), 0x5bd4490 (boxes one word: `DynClone::__clone_box`),
  0x64be670, 0x5bd4370 and 0x5bd4390.
- 0x5bd4390 boxes the word behind its argument and returns the vtable 0x64be690 itself in rdx.

## Inference

The table is the `dyn Hardfork` vtable of `&EthereumHardfork`, the impl that `#[auto_impl::auto_impl(&, Box)]` on the
`Hardfork` trait derives: 0x5bd4370 is its `name` (forwarding to the enum `name` match, folded into two table
loads) and 0x5bd4390 is its `boxed` (forwarding to `EthereumHardfork::boxed`, which is `Box::new(self)`, a box of a
`&EthereumHardfork` with this same vtable). Variant names are equal in 0.4.11 and 0.4.12; the harness uses 0.4.12,
the version in the node-aligned lock of RE-002-node115-alloy-trie-genesis.

## Implementation and comparison

[harness](harness) turns a static `&EthereumHardfork` into `dyn Hardfork` and calls `name`, `boxed` and `clone_box`
(rustc 1.95.0, ThinLTO, 4 codegen units, overflow checks, jemalloc; Cargo.lock seeded from
RE-002-node115-alloy-trie-genesis). [build.sh](build.sh) builds it into a new directory. [census.py](census.py)
(copied from RE-002-i11389-p20-sha512-engine) takes the same-name, same-length bodies from two fresh builds, requires
one relocation-qualified fit per target, writes [bodies.bin](bodies.bin), [records.json](records.json) and the shard
research/byte-windows/dep-p20-hardfork-name.json, and without options recomputes every result from the committed files.

| Target | Bytes | Raw-equal | Function | Window |
| --- | ---: | ---: | --- | --- |
| 0x5bd4370 | 32 | 25 | `<&T as Hardfork>::name`, T = EthereumHardfork | new: node115-i11389-p20-hardfork-name-5bd4370 |
| 0x5bd4390 | 48 | 39 | `<&T as Hardfork>::boxed`, T = EthereumHardfork | already registered: node115-w2-thinlto-5bd4390 |

The other bytes are the rip-relative and GOT fields listed in records.json; all 5 relocation symbols resolve
consistently between the two functions.

0x5bd4390 was registered from an axum `MakeErasedHandler` body and labelled as axum. The compiled `boxed` body here
(sha256 d670a000...) is byte-identical to that axum body, so code alone cannot tell them apart, but its vtable
operand 0x64be690 is the Hardfork vtable that also holds 0x5bd4370. This packet changes only that label; the
window source, evidence and counting stay as they were.

## Unknowns

0x64be670 (the slot after `__clone_box`) is not identified here. The first-party caller that uses `dyn Hardfork` is
not established. alloy-hardforks 0.4.12 is MIT OR Apache-2.0; its published .crate ships no license file, so none is
copied.
