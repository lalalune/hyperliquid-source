# RE-005: IntoIter fold of a storage snapshot row conversion, relocation-qualified (403 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed).
- Window: `0x2702d20..0x2702eb3` (403 B), the `vec::IntoIter::fold` body that `collect` drives for one `map`
  closure. Registered as component `storage` with dependency `rust-alloc`: it is a standard-library generic,
  instantiated for storage snapshot types. Found on the serialization part list (#3929); the code does no encoding.
  The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling, ThinLTO,
  16 CGUs. No `-Z` or comparison flags.

## Observations (offline.log)

- `0x2702d20` compiles to 403 B with 383/383 non-relocation bytes equal and 5 relocations, each resolved in #115:
  the `memcpy` GOT slot, two calls to `0x2829d50` (the input IntoIter drop, already registered), `_Unwind_Resume`
  and the `panic_in_cleanup` GOT slot.
- Its only direct caller is `0x22b6070` (421 B). That caller takes the input vector, a flag byte and a function
  pointer, allocates `len * 0xd0` bytes and calls the fold. `0x22b6070` is called six times from `0x22b6490` and
  `0x22b7d50`, which pass the function pointer from a stack argument.
- Input rows are 0xc8 bytes: 20 key bytes at 0 and a 0xb0-byte body at 0x18, whose drop is `0x277fc00`.
  Output rows are 0xd0 bytes with an 8-byte tag: tag 0 holds the key at 8 and the converted value at 0x20; tag 1
  holds the value at 8. `0x22fd4f0` (registered, storage) drops them through `0x230af10` at +0x20 or +8.
- The fold copies only 20 key bytes, and the keyed payload is built in a temporary and copied in whole.
- Negative controls: a keyed variant with two fields instead of one (key, value) payload gets a niche layout and
  in-place collection (`try_fold`, 333 B). The caller does not match: 86 B with 16 CGUs (`from_iter` stays a call),
  607 B with one CGU (the fold is inlined too). A corrupted body is rejected.

## Inferences and build devices

- The function is `|(key, body)| if flag { Out::A((key, f(body))) } else { Out::B(f(body)) }` collected into a Vec.
  The (key, value) tuple payload is inferred from the copy and layout above.
- All type names are stand-ins. Only sizes, offsets and drop calls are observed. `Node` puts its vector in the middle
  and uses `repr(C)` only so that the output enum gets a separate tag, as in #115; the real field order is unknown.
- `jem_shim.rs` (copied from RE-005-node115-serialization-encode-to-vec) gives allocator calls the tikv-jemallocator
  shape; `lib.rs` is empty.

## Open

- `0x22b6070` (421 B): in #115 `from_iter` is inlined into it and the fold is not. No codegen-unit layout tried for
  this packet gives that. Not registered.

## Reproduce

    python3 research/work-items/RE-005-node115-storage-snapshot-fold/rebuild.py --check
    python3 research/work-items/RE-005-node115-storage-snapshot-fold/rebuild.py --rebuild
    python3 research/work-items/RE-005-node115-storage-snapshot-fold/rebuild.py --negatives
    python3 -m unittest tests.test_storage_snapshot_fold_115 -v
