# Signer lists of the ABCI vote trackers

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only. RE-009 #3923 (ABCI).

Question: what do the two open callees of the height pruning routines do, and does an ordinary Rust expression give
their bytes?

## Result

Three complete unwind ranges, 4,975 bytes, equal outside the recorded relocation fields (4,826 bytes raw-equal; the
fields are not filled in). All three are `alloc` library code, `Vec::from_iter`, for a 20-byte key.

| Range | Bytes | Function | Feature |
| --- | ---: | --- | --- |
| 0x5b75fb0..0x5b766f2 | 1,858 | keys of one ordered set that are not in a second one | `upper` |
| 0x2352bb0..0x23532e2 | 1,842 | the same, other code band | `lower` |
| 0x234ce70..0x234d36b | 1,275 | keys of a hybrid map with 112-byte rows (20-byte key, 88-byte value) | `upper` |

## Observations in #115

* 0x5b75fb0 has two callers, the prune routines 0x5376540 (at 0x5376cfd) and 0x5376f80 (at 0x537773d). 0x2352bb0 is called
  by the relative with 96-byte rows, 0x28ad910 (at 0x28adffa).
* The argument is a set iterator of nine words and, at +0x48, a reference to the second set. Every key is copied to
  the stack before the search, and kept if the search fails.
* 0x234ce70 is called once, at 0x23e666b, by the set constructor 0x23e6570. The first word 2 selects the ring buffer
  arm; otherwise it is a tree iterator. The row stride is 0x70 and the edge array of a tree node starts at 0x4b0. That fits
  eleven 20-byte keys and eleven 88-byte values. What the value holds is unknown; the harness uses `[u64; 11]`.

So the call at 0x5b75fb0 collects the eligible addresses that have not signed. This agrees with the interpretation in
[RE-009-i3923-hash-signature-prune-115](../RE-009-i3923-hash-signature-prune-115/).

## Rebuild

`harness/` holds the pruning routine written from those findings (`l1`), a hybrid map (`base_stub`) and the roots
(`main_stub`). The two features add different further users of the shared set and map code. They only decide what is
inlined; they are build devices and say nothing about the node's callers. Build: rustc 1.95.0, `cargo build --release
--offline --locked`, ThinLTO, 4 codegen units for the binary, overflow checks, prefixed jemalloc. Objects of the
ThinLTO back end are compared.

## Controls

* `lower` gives only 0x2352bb0, `upper` only the other two. With 2, 3, 5, 6, 8 or 16 codegen units for the binary, neither
  feature gives any of the three.
* `replay.py --callees` compares the callees of the build with the functions reached in #115. The iterator steps
  0x5138730 and 0x2387b20 (534 bytes) and 0x23872a0 (540 bytes) are equal outside relocations.
* `replay.py --verify` flips one unmasked byte per window and requires a rejection. The unit test moves each extent by
  one byte in both directions.

## Limits

* The vector growth helper (0x5963a10 and 0x231e050, 142 bytes) keeps its layout arguments in #115; the build folds them
  (117 bytes). That callee is not claimed.
* The prune routines themselves (2,619 and 2,374 bytes) and the third difference list 0x2383db0 (1,446 bytes) are not
  reproduced. The best form of 0x2383db0 has 1,428 bytes. It differs only in the placement of the block after the
  descent to the first leaf, which #115 repeats.

## Replay

```sh
P=research/work-items/RE-009-node115-abci-signer-lists
python3 $P/replay.py --build work/signers
python3 $P/replay.py --verify --rebuild work/signers
python3 $P/replay.py --callees work/signers
python3 tools/run_tests.py --only tests/test_abci_signer_lists_115.py
```
