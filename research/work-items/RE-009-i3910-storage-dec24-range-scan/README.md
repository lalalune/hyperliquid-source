# RE-009 #3910: block table range scan 0x2698000 (1,484 B)

- Target: `artifacts/node/115/hl-node`, Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- One complete `.eh_frame` FDE, `0x2698000..0x26985cc`: the range read of the EVM archive block table.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks, v0 mangling, ThinLTO.
  rustc is called directly and only std is used. No Cargo.lock, no registry crate.

## Question

[RE-009-i3910-archive-scan](../RE-009-i3910-archive-scan/README.md) and
[RE-009-node115-block-table-keys](../RE-009-node115-block-table-keys/README.md) established what the function does and
left its byte identity open. Which source gives the exact body?

## Observations

- All 1,320 bytes outside 41 relocation fields are equal. Every call and GOT destination was read from #115. The key
  builders, decoder, pair-to-row projection and the drops listed in `verify.py` are pinned to their addresses.
- An empty key suffix gives no key, eight bytes give a big-endian height, and any other length is skipped. #115 keeps
  a separate "is there a key" test after each of the first two cases (0x269830d and 0x2698322) although the answer is
  constant there.
- A row that fails to decode is dropped and skipped. The error cleanup keeps an unused `cmp rax, 3` (0x2698372).

## Inferences from the build controls

Each choice is needed by this model; other spellings may give the same code.

- The key parser copies the suffix into a local array and reduces a loop over `0..count` with `last()`, where `count`
  is 0 or 1. That leaves the two constant tests. `fold` gave the same code in a scratch build; parsing the slice
  directly gives 1,516 B. The real parser may be a different loop, for example one over several key parts.
- The key is read through a small helper function. Written in the scan body it gives 1,490 B.
- The decode result is consumed as an iterator. With `ok()` the size is right but the error cleanup differs.
- The bounds are read before they are checked. Reading them through the reference reorders two loads.
- The height and the row meet only at the push, and the scan itself turns the pairs into rows.

## Limits

- `harness/table.rs` and `harness/archive.rs` hold stand-ins that fix sizes, offsets and drop behaviour. The archive
  row and its decoder have only their size and signature here. `harness/rocksdb.rs` follows the published 0.21.0
  iterator. All names are inferred.
- The panic Location of the null-iterator check is listed as `unchecked_data`. Bodies are unlinked: destinations are
  checked, not placed. Unwind records are compared in
  [RE-009-i3910-storage-dec24-unwind](../RE-009-i3910-storage-dec24-unwind/README.md). `src/node115-db` is unchanged. No gate changes.

## Reproduce

    p=research/work-items/RE-009-i3910-storage-dec24-range-scan
    python3 -B $p/verify.py --self-test --rebuild        (about a minute)
    python3 -m unittest tests/test_storage_i3910_dec24_range_scan_115.py

`--self-test` rejects 8 one-bit changes and one shifted relocation, and checks E8/E9 destinations and the FDE extent.
`--rebuild` makes two builds under an empty `CARGO_HOME`, which stays empty, and requires identical output; the five
source controls must not match. `offline.log` is one run.
