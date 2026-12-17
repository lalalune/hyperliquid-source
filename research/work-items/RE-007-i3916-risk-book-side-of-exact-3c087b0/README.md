# RE-007-i3916-risk-book-side-of-exact-3c087b0

Clean-room `#![forbid(unsafe_code)]` `rustc 1.95.0` reconstruction resolving the
sole remaining `extent-mismatch` window in `risk` (Issue #3916): **`0x3c087b0..0x3c08902` (`338 B`)**.

- **Target:** Linux x86-64 `hl-node` #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Prior state:** Registered as `node115-risk-book-side-of-3c087b0` with `comparison_mode: "extent-mismatch"`
  (`341 B` built vs `338 B` target, `+3 B` duplicate `mov [rbx], r12` store in `RE-007-node115-risk-book-lookups`).
- **Root cause & exact fix:** Wrapping the two `Some` branches inside a single `Ok(if row.key_a == key { Some((id, Side::A)) } else if row.key_b == key { Some((id, Side::B)) } else { return Err(LookupError::E2); })` expression lets `rustc 1.95.0` / LLVM sink `mov QWORD PTR [rbx], r12` into the shared `Ok(Some(...))` epilogue block while keeping `Ok(None)`, `Err(LookupError::E4)`, and `Err(LookupError::E2)` as independent early returns.
- **Result:** Exact **`338 / 338 B`** extent match, **`0` non-relocation differences** across all `306` non-relocation bytes (`8` compiler-emitted relocation slots, `32` relocation bytes), double-build deterministic, all negative controls rejected, and `3/3` Rust unit tests passing offline (`cargo +1.95.0 test --offline --locked`).
- **Scope note:** Leaves the pinned `RE-007-node115-risk-book-lookups` evidence untouched so existing digest checks remain green; provides a drop-in upgraded candidate for `node115-risk-book-side-of-3c087b0` registration.
