# Third signer difference list of the ABCI prune routines, 0x2383db0

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only. RE-009 #3923 (ABCI).

Question: does an ordinary Rust set difference give the bytes of 0x2383db0, which
[RE-009-node115-abci-signer-lists](../RE-009-node115-abci-signer-lists/) left open (best form there: 1,428 bytes)?

## Result

One complete unwind range, 0x2383db0..0x2384356, 1,446 bytes, equal outside the 15 recorded relocation fields
(1,390 bytes raw-equal; the fields are not filled in). It is `alloc` library code: `Vec::from_iter` over
`eligible.iter().copied().filter(|a| !signed.contains(a))` with a 20-byte key.

## Observations in #115

* Two direct calls, 0x28acc4d in 0x28ac490 and 0x28ad68d in 0x28aced0 (2,619 bytes each). Those are the lower-band hash
  signature prune routines described in
  [RE-009-i3923-hash-signature-prune-115](../RE-009-i3923-hash-signature-prune-115/). The upper-band ones, 0x5376540 and
  0x5376f80, call 0x5b75fb0 (1,858 bytes) at the same place.
* The argument has the layout recorded for 0x5b75fb0: nine words of set iterator, then at +0x48 a reference to the set
  that is searched. A key is kept if the search fails.
* 0x2383db0 calls the iterator step 0x2387b20 until the first missing key is found and walks the tree inline after
  that. Both loops call the tree search 0x1d65720.

## Rebuild

`harness/` holds the prune routine as a Rust model (`l1`), the hybrid map of the signer-lists packet (`base_stub`) and the
roots (`main_stub`). rustc 1.95.0, `cargo build --release --offline --locked`, ThinLTO, overflow checks, prefixed jemalloc,
5 codegen units for the binary. Objects of the ThinLTO back end are compared.

The feature `copy` adds a second user of the same set iterator, `s.iter().copied().collect()`. It only decides what is
inlined. It and the codegen-unit count are build devices and say nothing about the node's callers or build settings.

## Controls

* Without `copy` the function has 1,840 bytes.
* An earlier harness with one more unused root (a map destructor) gave the same match at 5 codegen units. At 3, 4, 6, 8
  and 16 it gave 1,840, 1,858, 1,156, 1,172 and 1,172 bytes, and at 1 and 2 no separate function.
* Two builds from empty target directories both give the recorded body.
* `replay.py --verify` flips one unmasked byte and requires a rejection. The unit test moves the extent by one byte in both
  directions and checks both call sites.
* `replay.py --callees`: 0x2387b20 (534 bytes) and 0x1d65720 (243 bytes) are equal to the functions the build calls at the
  same four places, outside relocations.
* `tools/unwind_compare_115.py`: range, call frame program, CIE, personality, LSDA and type entries are equal.

## Limits

* The vector growth helper 0x231e050 (142 bytes) keeps its layout arguments in #115; the build folds them (117 bytes). That
  callee is not claimed.
* This packet does not reproduce the four prune routines. They were matched later in
  [RE-009-node115-agy-abci-b1](../RE-009-node115-agy-abci-b1/). A search made here over about 1,100 source forms, with 17
  further roots that give the same set of calls as 0x5376540, found no match. Its most similar form has 2,589 bytes and a
  stack frame of 0x1f8 against 2,619 and 0x208.
* Type and field names in `l1` are a model.

## Replay

```sh
P=research/work-items/RE-009-i3923-address-difference-115
python3 $P/replay.py --build work/difference
python3 $P/replay.py --verify --rebuild work/difference
python3 $P/replay.py --callees work/difference
python3 tools/run_tests.py --only tests/test_i3923_address_difference_115.py
```
