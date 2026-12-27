# The keys of a map collected into a vector (0x3dcffa0)

- Component: foundation, dependency `rust-alloc` (issue #11390).
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** The complete function `0x3dcffa0..0x3dd0179` (473 bytes) equals the body that rustc 1.95.0 emits for
`<Vec<[u8; 20]> as SpecFromIter<_, Copied<indexmap::map::Keys<[u8; 20], V>>>>::from_iter`: equal length, 454 bytes equal without masking,
20 bytes in five relocation fields, no difference outside them. The unwind program and the exception table are equal too.

The harness function is `map.keys().copied().collect::<BTreeSet<[u8; 20]>>()` over an `IndexMap` (indexmap 2.7.1). The function is the first step of
that collect: the set's `from_iter` gathers the keys in a vector before it sorts them.

Observed in the node:

- The input is a pair of pointers with a stride of 0x98 bytes. 20 bytes are read at +0x80 of each element and stored in 20-byte rows. The first allocation holds at least four rows.
- The only caller is 0x451e030, at +0x13. It is registered as `BTreeSet::from_iter`, and it goes on with a one-element shortcut and a sorted bulk build.

| Field | Node address | Basis |
| --- | --- | --- |
| +0x75 `malloc` | 0x6355830 through slot 0x64df480 | registered jemalloc function |
| +0x149 `RawVecInner::reserve::do_reserve_and_handle` | 0x43bd910 | the harness compiles an equal body |
| +0x1ab `alloc::raw_vec::handle_error` | 0x141e264 through slot 0x64df498 | the harness compiles an equal body |
| +0x1cd `sdallocx` | 0x635de30 through slot 0x64df4a0 | registered jemalloc function |
| +0x1d5 `_Unwind_Resume` | 0x63f0a50 | PLT entry, by place |

Inferred, not proved: that the source map is an `IndexMap`. The stride and the key offset fit its bucket (value, hash, key), and other iterators over 152-byte
rows with a 20-byte field at +0x80 would give the same code. The map value is a stand-in of 120 bytes; only its size counts. The function names no type of
the program, so by the ownership rules it stays with the library. No owner of the call is claimed.

## Reproduce

From the repository root with rustc 1.95.0 and its Linux x86-64 target:

```sh
python3 -B research/work-items/RE-001-node115-map-keys-to-set/verify.py --rebuild --controls
python3 -B tools/run_tests.py --only tests/test_map_keys_to_set_115.py
```

`verify.py` is the engine of [RE-001-node115-vote-map-from-unique](../RE-001-node115-vote-map-from-unique/README.md), unchanged. Without options it replays the
stored body, which keeps the compiler's empty fields. [offline.log](offline.log) is the output of the first command.
