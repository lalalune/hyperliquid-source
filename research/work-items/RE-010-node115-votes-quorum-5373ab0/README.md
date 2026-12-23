# RE-010-node115-votes-quorum-5373ab0

Node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`),
component `l1-shared` (#3914). One complete `.eh_frame` FDE, `0x5373ab0..0x5373e34` (900 B), rebuilt from the Rust
source in `probe/` with rustc 1.95.0 (ThinLTO, codegen-units 4). The compiled function equals #115 in all 832 bytes
outside its 17 relocation fields (68 B); 834 bytes are raw-equal.

## What the function is

Observed: `0x5373ab0` is called twice from `0x5378220` (the 10,297 B quorum walker next to the registered
`RawSignatureTracker::get_quorum` twins). Its first argument holds two `L1Map`s: one of 32-byte keys with no value at
`+0x00` (row stride 32, `shl 5`) and one of 20-byte keys with no value at `+0x20` (row stride 20). It

1. collects the 32-byte keys into a Vec (`0x5b7d220`), sorts it (insertion sort `0x53f0100` up to 20 items, else
   `driftsort_main` through GOT `0x64e4e18`), allocates a 0x170-byte leaf and bulk-builds a `BTreeSet` (`0x4d079a0`);
2. calls `0x36c7f70(a, a+0x58, &set)` (the staking quorum check) and drops the set (`0x5246b60`);
3. if that passed, builds the 20-byte key set through the shared `BTreeSet<[u8;20]>::from_iter` `0x5348cf0`
   (also called twice from `0x5375fa0`), calls GOT `0x64e0160` -> `0x14cf1d0(r, b, &set)` and drops it (`0x5247710`).

Inferred: this is `Votes<Digest, Address, ()>::quorum`, the same generic as the registered `0x3687710`
(RE-010-node115-l1-shared-quorum-and-get-twins), instantiated with a different second check (`b: &BTreeSet<Address>`,
checked by `0x14cf1d0`) and compiled in a different codegen unit, where the Digest `from_iter` is inlined.

## Source and build recipe

`probe/src/lib.rs` is the `Votes::quorum` of the twins packet with `key_set(m) = keys(m).collect()`. The callees
`ua::sets_has_quorum` (for `0x36c7f70`) and `base::ext_share` (for `0x14cf1d0`) are stand-ins with the same
signatures; their bodies are not compared. `probe/base` is the `base` crate of the twins packet plus `ext_share`
and `sort_digests`/`sort_addresses`.

Three conditions make the bytes come out right (each shown by `cases.py`, output in offline.log):

- rustc 1.95 reuses the upstream crate instance of a generic marked `#[inline(never)]` even without
  `-Zshare-generics`. `driftsort_main` is `#[inline(never)]`, so once `base` sorts a `Vec<Digest>` the
  probe calls the copy in `base` through the GOT, as #115 does, while `insertion_sort_shift_left` stays a local
  copy (direct call). With `sort_digests` not sorting, the function is 561 B.
- Codegen-unit placement: the Digest `from_iter` must be internal to the unit of `quorum` (one caller, so it is
  inlined), the Address `from_iter` must also be used from another unit (external, so it stays out of line), and
  the Vec collect must be external. Module `ua` holds those other users and a size-only padding function `pad`
  that keeps it the largest unit, so rustc merges the std btree units into the unit of `quorum`. Without the
  padding: 545 B.
- codegen-units 4 (3 gives 909 B, 5 gives 561 B). `verify.py` exports `CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4`.

## Reproduce

```
python3 -B research/work-items/RE-010-node115-votes-quorum-5373ab0/verify.py
python3 -B research/work-items/RE-010-node115-votes-quorum-5373ab0/cases.py
python3 -m unittest tests.test_l1_shared_votes_quorum_5373ab0_115
```

`verify.py` builds the probe offline (`Cargo.lock` has no registry packages), compares the post-LTO object with
node #115 and resolves every relocation field in #115: drop glue by label, the other callees by the names in its
`STANDIN` table (Vec collect, bulk_push, insertion sort, driftsort, the Address set builder, the two quorum checks,
the jemalloc shims, handle_alloc_error). It fails on any byte difference outside the relocation fields.
The captured binary is only read, never executed.

## Limits

- Relocation fields are checked by destination name, not by the callee bytes. `0x36c7f70`, `0x14cf1d0`,
  `0x5348cf0` and `0x5b7d220` are separate functions with their own windows (or none yet).
- The padding module is a build device, not a claim about the original source layout.
- Not covered here: `0x5378220` (the caller), `0x5375fa0` and `0x53758a0` (same unit, still open).
