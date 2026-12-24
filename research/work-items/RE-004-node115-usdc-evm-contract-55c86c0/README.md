# RE-004: node 115 USDC EVM-contract setter 0x55c86c0 (partial, unequal extent)

- Component: assets (spot token metadata; panic locations l1/src/spot_meta.rs:119:33 and :125:37). The owner table
  (RE-001-node115-l1-margin-closure/held.tsv) and the assets inventory list it as assets, lead by callers; its one
  direct caller is the dex-registry dispatcher 0x5397b50.
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301,
  FDE 0x55c86c0..0x55c8c5f (1439 B, frame 0xa8).
- Result: **partial** (updated 2026-12-24). The rebuilt body is 1450 B (frame 0x98); 231 of 312 target instructions are equal
  with registers masked, 245 with registers and stack slots masked, 227 with operands exact, 193 raw-equal bytes. Not
  reproduced. Before: 1517 B (frame 0xb8), 217 / 230 / 187 and 179.
- Window: node115-fp-orderbook-p03-usdc-evm-contract-55c86c0 (extent-mismatch, assets).

## Reproduce

    python3 -B research/work-items/RE-004-node115-usdc-evm-contract-55c86c0/record.py --out "$TMPDIR/evrec"
    python3 -B research/work-items/RE-004-node115-usdc-evm-contract-55c86c0/record.py --out "$TMPDIR/evrec" --variants
    python3 tools/run_tests.py --only tests/test_assets_usdc_evm_contract_55c86c0_115.py

The build is offline (cargo +1.95.0 build --release --offline --locked) and works with an empty CARGO_HOME: every crate is a
vendored copy under src/*/vendor ([patch] paths in harness/Cargo.toml). Two clean builds in the same directory gave
identical bodies.bin and compiled.json. offline.log holds both record.py commands and their output.

## Observations (from the #115 bytes)

- Arguments: rdi = result (u16 tag 0xee with a static str at +8/+16 for errors, tag 0x1a2 for success), rsi = state,
  rdx = pointer to a 20-byte address.
- The system address of token 0 is built first: 0x2222...22 when the state dword at +0x80 is 1 and the qword at +0x88
  is 0, otherwise byte 0x20 followed by 19 zero bytes. The 20-byte argument is compared with a zero address held on the
  stack.
- Non-zero address: an empty token vector (+0xb0 pointer, +0xb8 length, 0x158-byte entries) panics through
  core::option::unwrap_failed (GOT 0x64df830 -> 0x1680c10) with location l1/src/spot_meta.rs:119:33. Each token with
  its byte flag at +0x12c set has its 21 bytes at +0x12d copied to the stack and its first 20 compared with the argument;
  a match returns "Address is already used as EVM contract" (39 B). A non-zero qword at state +0x4dd8 returns "must unset
  usdc evm contract first" (34 B). Then the user-state map at state +0x3f0 is searched for the system address
  (IndexMap::get 0x4716cc0, with a LazyLock empty default whose Once is completed through GOT 0x64df9f0 -> 0x5c87d50),
  and token 0 is read from its small/large map (ring search 0x45584b0, or an inline B-tree walk over u64 keys, 24-byte
  values at node +0x60, length at +0x16a, edges at +0x170). Only the first value word (the total) is used. Token 0
  (location :125:37) gets flag 1, the address and byte 0xfe at +0x141. Then entry(system).or_default() on the IndexMap
  at state +0x14d8 (hash 0x4ef4560, find 0x4eff000, or_default 0x582c250; the same map as
  RE-004-node115-address-ntl-totals), and three direct calls to 0x3bfa910 (SpotBalance::apply_delta,
  l1/src/spot_clearinghouse/types.rs:159) on state +0x80: system address, token 0, debit 1, the total, 0; zero address,
  token 0, debit 0, the total, 0; system address, token 0, debit 0, 0x7fffffffffffffff, 0. State +0x4dd8 is then set to
  0x7fffffffffffffff.
- Zero address: spot_hold_fits_total (GOT 0x64e64a0 -> 0x3bf4fa0) on state +0x80 with a copy of the system address,
  token 0 and the qword at +0x4dd8; false returns "unable to unset usdc evm contract" (33 B). Otherwise the same
  entry().or_default(), one 0x3bfa910 call (system address, token 0, debit 1, the +0x4dd8 value, 0), and +0x4dd8 = 0.

## Inferences (not observed)

All names; that state +0x80 is the spot clearinghouse with the token list at +0x28 and the user states at +0x370
(layout taken from src/node115-risk-spot-balance-guards); that +0x80 is an Option<u64> holding the native token; that
the token field is Option<EvmContract { address, evm_extra_wei_decimals: i8 }> and 0xfe is decimals -2; the meaning of
+0x4dd8 (named usdc_evm_locked here). The result type is a stand-in Result<(), Error> whose repr(u16) error enum puts
the message variant at 0xee and leaves 0x1a2 as the Ok niche. 0x3bfa910 and 0x3bf4fa0 are local stubs (a crate-private
function for the direct call, a public one for the GOT call); their bodies are not modelled.

## What differs

- Resolved: with an #[inline] Hash impl on the address, #115 and the build both hash the original system-address slot; the
  balance lookup takes the address by value, which gives the copy #115 passes to IndexMap::get 0x4716cc0. Both are
  inferences from the generated code.
- Block placement: #115 places the zero-address path (hold check, hash, find) between the empty-token panic and the
  token scan; the build places the scan and its two errors first. Most unequal instructions are that moved block.
- #115 keeps state +0x80 in r15 throughout and spills the address argument to +0x70; the build recomputes state +0x80 and
  keeps the argument in r12. This and the slot of the token key account for the frame difference.
- The build copies the zero address of the second apply_delta from the stack local; #115 writes zeros.
- The token scan tests the flag with cmp byte, 0 where #115 uses test byte, 1.
- The :119 and :125 locations are not reproduced (the harness file is not padded to those lines); they are relocation
  data and do not change the compared code bytes.

## Negative results (offline.log)

l1 codegen units 1, 4 and 16 (156, 149 and 231 of 312); the balance lookup by reference (222); the scan written as
any(matches!(..)) or filter_map(..).any(..) (202, but frame 0xa8 and 248 with stack slots masked: no 21-byte copy, unlike
#115), map(|c| c.address) == Some(addr) (235, 1482 B) and is_some() && unwrap() (230); comparing with a zero literal instead
of a zero local (227, 1396 B). Tried but not in the log (scratch builds only, numbers not evidence): indexmap 2.10.0 instead of
2.7.1, a repr(u16) outcome enum instead of Result, and the unset branch written first.

## Next

Find what places the zero-address path before the token scan. std::hint::cold_path on the set path (scratch builds) gives
873 to 951 B, so a cold set path is not the reason. Then pad spot_meta.rs so the two locations land on lines 119 and 125.
