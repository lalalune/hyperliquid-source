# RE-009 #3910: storage snapshot row conversion 0x22b6070 (421 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Component: storage. Window: `0x22b6070..0x22b6215`, one complete `.eh_frame` FDE.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling,
  ThinLTO, 3 codegen units for the harness crate. rustc is called directly; there is no Cargo.lock and no registry crate.

## Question

[RE-009-i3910-storage-dec24-snapshot-inplace](../RE-009-i3910-storage-dec24-snapshot-inplace/README.md) matched the
in-place sibling 0x22b6220 and left this function at 82 of 98 instructions: #115 computes the allocation size before
the capacity check. What moves the multiplication?

## Observations

- `0x22b6070(out, vec, flag, f)` allocates `len` rows of 208 bytes, reserves again if the iterator is longer, and
  drives the registered fold 0x2702d20 over the 200-byte input rows.
- `harness/conv.rs` compiles to 421 B. All 381 bytes outside the 10 relocation fields are equal (386 raw-equal).
- Every relocation destination was read from #115: the fold, `do_reserve_and_handle` 0x231e050, the input iterator
  drop 0x2829d50 (twice), the output vector drop 0x22fd4f0, `handle_error`, `malloc`, `panic_in_cleanup` (twice) and
  `_Unwind_Resume`. All direct call destinations are FDE starts.
- The converter is the same generic closure as in the sibling packet, with a 176-byte payload.

## Inferences and build devices

- The shape follows from the codegen-unit partition, read with `-Zprint-mono-items` in scratch builds. It needs
  `RawVecInner::try_allocate_in` in the unit of `from_iter`, and `IntoIter::fold` in another one. With
  `try_allocate_in` elsewhere the multiplication sinks below the capacity check.
- #115 does not return the out pointer in `rax`. LLVM leaves that out only when it knows all callers, so the callers
  (`drive`) are in the converter's module. In #115 the direct callers are at 0x22b6667 and 0x22b7f27 onwards, six calls.
- `Node` has the fields of the recursive drop `0x230af10`, so the output vector drop `0x22fd4f0` and its callees are
  compiled as in #115. 9 of the 10 references are equal; the tenth is `do_reserve_and_handle`, 142 B in #115 and 117 B
  here ([reference check](../RE-009-i3910-storage-reference-check/README.md)).
- `fillers` and `users` only shape the units; they are not recovered code. All names are stand-ins.
- The window has no `dependency`, for the reason given in the sibling packet: it holds the conversion closure's
  environment with `alloc`'s collect inlined into it. No #115 string or Location names the function.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-snapshot-convert
    python3 -B $p/verify.py --self-test --rebuild
    python3 -m unittest tests/test_storage_i3910_dec24_snapshot_convert_115.py

`--self-test` rejects eight one-bit changes and one shifted relocation, and checks E8/E9 destinations and the FDE
extent. `--rebuild` makes two builds under an empty `CARGO_HOME`, which stays empty, and requires identical output;
three source controls must not match. `offline.log` is one run.
Bodies are unlinked: destinations are checked, not placed. Unwind tables are not compared. No gate changes.
