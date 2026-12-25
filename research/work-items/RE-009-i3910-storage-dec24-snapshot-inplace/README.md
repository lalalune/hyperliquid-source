# RE-009 #3910: in-place storage snapshot row conversion 0x22b6220 (609 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- Component: storage. Window: `0x22b6220..0x22b6481`, one complete `.eh_frame` FDE.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling,
  ThinLTO, 3 codegen units for the harness crate. rustc is called directly; there is no Cargo.lock and no registry crate.

## Question

[RE-005-node115-storage-snapshot-fold](../RE-005-node115-storage-snapshot-fold/README.md) matched the fold that
`0x22b6070` drives over the same input rows. What source gives the sibling converter `0x22b6220`?

## Observations

- `0x22b6220(out, vec, flag, f)` walks 200-byte rows (key at 0, 176-byte body at 0x18). With the flag set it writes
  tag 0, the 20-byte key at 8 and `f(body)` at 0x20; otherwise tag 1 and `f(body)` at 8. The output row is also 200
  bytes, and the output `Vec` reuses the input capacity and pointer.
- `harness/conv.rs` compiles to 609 B. All 565 bytes outside the 11 relocation fields are equal (571 raw-equal).
- Every relocation destination was read from #115: `memcpy`, `panic_in_cleanup` and `_Unwind_Resume`, the body drop
  `0x277fc00` (twice), the input iterator drop `0x2829d50` (twice), the in-place guard drop `0x2778e10` and the
  source-buffer guard drop `0x2305a10`. All direct call destinations are FDE starts.

## Inferences and build devices

- The body is the one-line closure of `convert::conv` collected into a `Vec`. It is the closure already used for
  `0x2702d20`, here with a 168-byte result, so that input and output rows have equal size and `collect` works in place.
- That both converters are instances of one generic function is an inference. All names are stand-ins.
- `Node` has the fields of the recursive drop `0x230af10`: three byte vectors and the child nodes. With it the drops this
  function calls are compiled as in #115 too, and all 11 references are equal
  ([reference check](../RE-009-i3910-storage-reference-check/README.md)). An earlier `Node` held plain words and gave the
  same 609 bytes but a 195-byte node drop. `Out` is `repr(u64)` to keep a separate tag; that is a choice of the harness.
- The `users` modules are build devices. Without other users of the body type, LLVM folds the body drop into the row
  drop, and the codegen units merge differently (see the source controls).
- The window has no `dependency`: the function takes a callback and holds the conversion closure, with `alloc`'s
  in-place collect inlined into it. No #115 string or Location names the function itself.

## Sibling

`0x22b6070` (421 B), with 208-byte rows, is matched in
[RE-009-i3910-storage-dec24-snapshot-convert](../RE-009-i3910-storage-dec24-snapshot-convert/README.md).

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-snapshot-inplace
    python3 -B $p/verify.py --self-test --rebuild
    python3 -m unittest tests/test_storage_i3910_dec24_snapshot_inplace_115.py

`--self-test` rejects eight one-bit changes and one shifted relocation, and checks E8/E9 destinations and the FDE
extent. `--rebuild` makes two builds under an empty `CARGO_HOME`, which stays empty, and requires identical output;
two source controls (no other users, four codegen units) must not match. `offline.log` is one run.
Bodies are unlinked: destinations are checked, not placed. No gate changes.
