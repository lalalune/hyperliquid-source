# RE-004 node #115 token name + amount fold 0x37bf640 (PARTIAL, no window)

Target: node #115 (sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301), FDE
0x37bf640..0x37bf82b (491 B, slice sha256 4b0737c83b638067b9677c8f268a45050f5e431278165065e4d127d3c8797856).
Component: assets (RE-004, issue #3908). Status: **partial** - the rebuild has the target length and
instruction sequence but is **not** relocation-qualified, so no byte window is registered.

## Result (offline.log)

- Compiled body 491 B = target 491 B, 123 instructions each, 453/491 raw-equal bytes,
  12 non-relocation difference bytes, relocation_qualified False.
- The whole residual is one register-allocation swap: the token-record offset
  (asset % 10000 << 5) lives in r12 in the target and r15 in the rebuild; the cloned-name pointer
  is r15 in the target and r12 in the rebuild. No other instruction differs.
- variants.sh (logged): with a Freeze row type (plain u64 third field) the body is 501 B; with the
  divisor read after the amount conversion it is 491 B with 428 raw-equal bytes.

## Observations (from the target bytes)

- Out-of-line Map<slice::Iter<_>, F>::fold used by Vec extend: rdi = {begin, end, &meta},
  rsi = {&len, local len, buffer}; output elements are 32 B (String cap/ptr/len, f64 at +0x18).
- Input rows are 24 B: u64 at +0 (asset id), i64 at +8 (amount, converted with cvtsi2sd), +0x10 never read.
- Lookup: asset / 10000 (multiply by 0x346dc5d63886594b, shr 11) must equal the u64 at meta+0x50;
  asset % 10000 is bounds-checked against meta+0x10 and indexes 32-byte records at meta+0x08.
- Record: name String at +0 (ptr +8, len +0x10), decimals byte at +0x1d. The name is cloned
  (GOT 0x64df480 allocation, GOT 0x64df508 memcpy, dangling pointer 1 when empty, handle_error on failure).
- Amount 0 gives 0.0; otherwise amount / table[decimals], table = private .rodata at 0x7c8b68,
  256 f64 powers of ten built by repeated multiplication (rip-relative lea, no bounds check).
- Failed lookup with nonzero amount: Option::unwrap_failed (GOT 0x64df830, Location 0x64768a8).
  Failed lookup with zero amount: empty String and 0.0.
- The amount is loaded after the name clone on each path (not hoisted to the loop head).

## Inferences

- Source shape (harness/l1/src/tm.rs): rows.iter().map(|r| { let t = meta.token(r.asset);
  name = t.map(clone).unwrap_or_default(); v = if amt == 0 {0.0} else { d = POW10[t.unwrap().decimals]; amt as f64 / d } }).collect().
- The row type is not Freeze (stand-in: Cell<u64> third field). Evidence: with a Freeze row, rustc marks the
  closure argument noalias and LLVM hoists the amount load above the allocation (variant A, 501 B).
- All type and field names are invented; only offsets, control flow and call targets are observed.

## Unknowns / next step

- What fixes the r12/r15 swap. No effect on it: name spellings (clone, cloned, match, if let, map_or_else),
  match/if arm orders, amount test forms, lookup helper forms, output tuple vs struct, Cell position or
  AtomicU64, Meta in a separate crate, codegen-units 1/16/64, overflow-checks off, debuginfo 0/1/2/line-tables.
  These were run in a scratch sweep, not logged here; they are leads, not evidence.
  Greedy allocator priority is close (offset and name-pointer live ranges of similar length), so a
  pre-RA IR difference in the real build is the likely cause.

## Reproduce

    CARGO_TARGET_DIR=/tmp/tmp_tm RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release \
      --target x86_64-unknown-linux-gnu --offline --locked --manifest-path RE/harness/Cargo.toml
    python3 RE/compare.py /tmp/tmp_tm/x86_64-unknown-linux-gnu/release/deps
    RE/variants.sh

(RE = research/work-items/RE-004-node115-token-amount-fold.) Harness code is MIT.
