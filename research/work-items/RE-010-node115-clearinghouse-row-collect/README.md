# RE-010: clearinghouse row collect (Vec::from_iter and Map::try_fold)

Component dex-registry (callers in l1/src/dex_registry/clearinghouses.rs), issue 3919 (exchange part p01).
Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static comparison.

Six complete FDEs, 4,284 bytes, all newly registered. They are standard-library code instantiated for the
node types, so they are tagged rust-core (Map::try_fold) and rust-alloc (Vec::from_iter) and are not
first-party credit.

| Function | Direct copy | Timed copies | Bytes each |
|---|---|---|---:|
| Vec<Option<Entry>>::from_iter (GenericShunt::next inlined) | 0x234dd40 | 0x5b9bec0, 0x5b9aba0 | 689 |
| Map<Enumerate<slice::Iter<Row>>, _>::try_fold | 0x294d8b0 | 0x543fcd0, 0x5440ad0 | 739 |

## Observations

- 0x234dd40 is called by 0x2830710 (clearinghouses.rs). It calls the step 0x294d8b0 twice (first element,
  then the extend loop), allocates 0xf0 bytes for 4 elements of 0x3c bytes (alignment 4) and grows through
  do_reserve_and_handle 0x231e050. It stops when the step returns 3 or 2.
- 0x294d8b0 walks 48-byte rows with an index, passes a 32-byte environment {capture, &index, capture, row}
  by reference to 0x22e4c80 and receives a 112-byte result whose 16-bit tag 0x1a2 means Ok. The Ok payload
  is a u32 tag at +4 (0 or 1) and 56 more bytes. An error replaces the residual (the old error is dropped by
  0x29ec3c0 unless it holds 0x1a2). The index increment is overflow-checked (panic location
  enumerate.rs:120:17).
- The timed copies call 0x5362470 (the same callee for both) and drop errors with 0x5630000. The step
  pairs are 0x5b9bec0 -> 0x543fcd0 and 0x5b9aba0 -> 0x5440ad0.

## Inferences

- The niche values (Continue 2/3 in the step, 2 or 3 ends from_iter) fit Option<Entry> with a niche-free
  56-byte Entry: the collect is `rows.iter().enumerate().map(..).collect::<Result<Vec<Option<Entry>>, Error>>()`.
  With a two-variant enum as Entry every niche value is one higher (an earlier probe, not kept).
  With filter_map(Result::transpose) the step is inlined into GenericShunt::next instead.
- The 0x5362470 callee is shared by two timed instances, which fits a non-generic per-row function. Here it
  is a plain `#[inline(never)]` fn taking &Env (a build device; its body is not compared).
- The Error type is the 112-byte stand-in of RE-010-node115-asset-key-try-fold. Its real variants are not known.
- All type, field and function names are chosen here.

## What is compared

- Every function has the exact FDE extent. With each operand placed at its stated address, all 4,284 bytes
  equal the node (the raw-equal counts in offline.log are before placement).
- Operands: callees must be FDE starts. GOT slots (panic_const_add_overflow, _rjem_malloc, handle_error,
  _rjem_sdallocx) are checked through their relative relocations. The panic location is checked by content
  (file string through its relocation, line 120, column 17). _Unwind_Resume goes through its PLT stub.
  Within one build a callee symbol stands for one address only, and one rebuilt instance for one start only.
- CIE, CFI and the exception table of each function equal the node.

## Not compared

- The per-row functions 0x22e4c80 / 0x5362470 and the caller 0x2830710 (2,801 bytes).

## Build

rustc 1.95.0 --emit=obj, codegen units 16, thin LTO, overflow checks on, prefixed jemalloc (harness of
RE-010-node115-end-block-caller). `--cfg direct` and `--cfg timed` give the two builds. `verify.py --rebuild`
recompiles and checks that records.json and rebuilt.hex are unchanged.
