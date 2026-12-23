# RE-001-i3928-http-anyclone-clone-box

Rust 1.95.0 rebuild of one published-crate monomorphization in Linux x86-64 node #115
(`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):
`http::extensions::AnyClone::clone_box` for a 17-byte, align-1 `Clone` type, at `0x25ebd70..0x25ebdaa` (58 B).

## Observations (from #115)

- The body allocates 17 bytes with jemalloc `malloc` (GOT), copies 16 + 1 bytes, returns the box with the vtable at
  `0x6433038`, and calls `handle_alloc_error(1, 17)` on failure.
- The vtable at `0x6433038` holds drop = none, size 17, align 1, then (relocated) `0x25e7530`, `0x25ebd70` (this
  function), `0x25ebd50`, `0x25ebd40`, `0x25ebd60`. That is the slot order of the http 1.x trait
  `AnyClone: Any { clone_box, as_any, as_any_mut, into_any }` after `Any::type_id`. The three 11-byte slots
  `0x25ebd40/50/60` were already registered (RE-001-node115-alt-serde-json-seq-tuples-w2) as AnyClone methods for `IpAddr`.
- No direct caller: the function is reached only through the vtable.

## Inference

- The value type is `std::net::IpAddr` by layout (17 B, align 1, plain copy). The `type_id` constant cannot confirm it,
  so the label says "by layout". The code is http crate code (dependency `vendored-crates`), not first-party credit.

## Result

- `harness/src/main.rs` restates the http generic impl (`impl<T: Clone + Send + Sync + Any> AnyClone for T`) with a
  jemalloc-shaped global allocator, built by `build.sh` (cargo thin LTO, 16 codegen units, not linked).
- The post-LTO body matches #115: 58 bytes, 46 raw-equal, all 46 bytes outside the 3 relocation fields equal; the
  relocations resolve to `_rjem_malloc`, `handle_alloc_error` and a vtable whose words and five method slots match.
  Of the 218 #115 FDEs of this length only `0x25ebd70` matches. See `offline.log`.
- Registered: 1 new window, 58 B, in `research/byte-windows/foundation-http-anyclone-clone-box.json`.

## Reproduce

```bash
bash research/work-items/RE-001-i3928-http-anyclone-clone-box/build.sh "$TMPDIR/acp"
python3 -B research/work-items/RE-001-i3928-http-anyclone-clone-box/verify.py "$TMPDIR/acp"
python3 -B research/work-items/RE-001-i3928-http-anyclone-clone-box/verify.py
python3 tools/run_tests.py --only tests/test_http_anyclone_clone_box_115.py
```

## Withdrawn (2026-12-23)

The window 0x25ebd70..0x25ebdaa is no longer registered from this packet: RE-001-i3929-shared-copy-vtable registered the same extent (merge 3cef1f8dfb, 08:13Z) before this packet landed (1f0bc1d972, 09:52Z). The comparison in records.json and offline.log stays as evidence; withdrawn.json records the reason. Observation for that packet owner: its window carries dependency rust-alloc, but the function is the http crate AnyClone::clone_box (vtable 0x6433038 slots), i.e. vendored-crates.
