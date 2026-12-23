# RE-007-node115-hip3-order-check: HIP-3 order admission check 0x5aed4a0 (partial, unmatched same-extent candidate)

Status: **partial**. One node 115 function, 554 B (complete .eh_frame FDE 0x5aed4a0..0x5aed6ca), is rebuilt from
source at the same length with the same two relocation fields. Outside relocations **2 bytes differ** (offsets 473
and 477): node 115 has `cmp r12,0x270f; ja`, the rebuild `cmp r12,0x2710; jae` (same branch, other predicate spelling).
It is registered as an unmatched same-extent candidate, not as a match. All numbers are in offline.log.

## Observations (from node 115)
- Arguments: out (Result <(), L1Err>, Ok = u16 tag 0x1a2), clearinghouse, &user (20 bytes), asset, size, flag, and on
  the stack a state pointer whose byte +0x1709 is passed on.
- size == 0 and not flag: Err 0x62. BTreeSet<u64> at ch+0x4c8 contains asset: Err 0x75. Option at ch+0x378 is None
  (i64::MIN niche): Ok.
- Else calls GOT 0x64e5a90 = 0x4488820 (risk check_cross, registered by RE-007-node115-position-queries) with a 20-byte
  stack copy of the user. A result other than 0x800000000000001b becomes Err 0xc8 with a u32 asset at +4 and the
  32-byte result at +8; the u32 is asset if <= 9999, asset + 100000 if <= 99_899_999, else u32::MAX (add out of line).
- Then Ok if ch+0x120 (length of the BTreeSet<[u8;20]> at ch+0x110) < ch+0x498 (a usize in the HIP-3 record),
  else that set must contain the user (memcmp 20 through GOT 0x64dfb50) or Err 0x177.
- Callers 0x517bb28, 0x57cb0ea, 0x5a21fbe. owners.tsv (RE-001-node115-function-owners) lists the function as lead
  orderbook (inventory), so the window is filed under orderbook.

## Inferences (probe/l1/src/lib.rs)
- `let ok = sz != 0 || reduce_only; if !ok` gives the setne/or guard; `sz == 0 && !reduce_only` does not
  (control `--cfg and_guard`).
- The wire id uses the `std::hint::cold_path()` form of RE-001-i3925-p01-perp-px-check; without it the add stays
  inline and the body is 550 B (control `--cfg plain_wire`).
- check_cross takes the user by value and may write it (so the caller copies), and lives in another module so it
  stays out of line; `st.mode` is read before the call.
- Field names (halted, users, max_users, Mode) are stand-ins; only offsets, widths and control flow are observed.

## Unknowns
- The source form that yields `icmp ugt asset, 9999` (ja 0x270f) while keeping the cold add block. About 40 variants
  were tried (range patterns, nested ifs, > and >= spellings, division forms, separate crate); none gave both.
  0x366c160 (RE-001-i3925-p01-perp-px-check) has the same 2-byte residual.
- The real names of the error variants and of the HIP-3 cap field.

## Reproduce
    python3 verify.py            (committed bodies, relocation lists and differing offsets)
    python3 verify.py --rebuild  (rebuild with cargo +1.95.0, release, codegen-units 16, Thin<O; runs the controls)
