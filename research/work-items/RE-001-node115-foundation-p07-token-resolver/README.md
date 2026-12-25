# RE-001-node115-foundation-p07-token-resolver: ledger token-name resolver 0x46dbba0

Status: 1 window, 0x46dbba0..0x46dc0ac (1,292 B, 1,205 raw-equal), relocation-qualified against a compiled body (rustc 1.95.0).
Component exchange: the body passes the Location `l1/src/exchange/impl_ledger.rs:1812:45` to the outcome lookup and inlines a
row accessor whose `Option::unwrap` Location is `l1/src/spot_meta.rs:119:33`. Found on the foundation-p07 part list (address
proximity only). Behaviour was already described by RE-004-i3908-spot-send-token-row (emulated rows) and modelled in
`src/hl-node/src/spot_send.rs` and `src/node115-symbol-prefix`; this packet adds the compiled match.

## Observations (from #115, offline.log)
- No direct callers; GOT slot 0x64e50f8 (R_X86_64_RELATIVE -> 0x46dbba0) has 21 call sites, among them the spotSend
  dispatcher call at 0x2c09c78.
- Arguments (name ptr, name len, ledger); returns (found: bool in al, index in rdx), i.e. `Option<usize>`.
- `StrSearcher::new` with a one-byte needle `:` (a `&str` pattern), `Vec<&str>` collect (0x1532ee0), the Vec freed before
  the two-part test; H128 parser 0x5bb84d0, `token_id_to_token` 0x3c49540 (Ok tag 0x1a2), exclusion test 0x3c07600, row bound
  and `unwrap_failed`, name compare bcmp(sym, row.name); 4-byte USDC/PURR shortcuts; `outcomeToken` prefix, inlined
  `u64::from_str` and `u64::to_string` round trip; `n % 10` side 0/1 selects offset 0 or 0x20; key check 0x3c06c10 (direct
  call, Err tag 0xfc) whose result is re-tested after a 0x70-byte copy; outcome get 0x3c068c0 (GOT, Location operand).
- 0x5bb84d0, 0x3c49540, 0x3c07600 and 0x3c068c0 are called through the GOT, 0x3c06c10 directly.

## Source shape (inference, proved by the compare)
`harness/l1/src/exchange/impl_ledger.rs` (`qualified`, `resolve_token`) and `harness/l1/src/spot_meta.rs` (`token`). The
decisive details, each checked by a negative control in `variants/` (offline.log):
- `name.split(":")` (str pattern; v1 uses a char) collected in a helper `qualified` returning `Option<(&str, &str)>` (v3 matches
  the Vec temporary in place);
- the H128 is passed BY VALUE to `token_id_to_token` (v2, by reference: frame 0x108 instead of 0x118, the H128 slot then
  shares stack with the 0x70-byte Error copy);
- the outcome key check is folded into `Result<u64, Error>` (`check(k)?; Ok(k)`, inlined) before `.ok()?` (v4 without it);
- the side is an enum indexing a two-field side map (offsets 0 / 0x20 chosen per branch);
- the stand-ins called through the GOT in #115 live in another crate (`errm`); the key check is in the same crate.

## Stand-ins (not claims about #115 code)
- `errm::Error`: layout-equivalent model of the shared 418-variant, 112-byte Error enum (RE-005 / RE-001-i3925-vaults-error-drop
  model; tag 0xfc = E252, Ok niche 0x1a2).
- `errm::sm`: `H128`, `FromHexError` (layout of rustc-hex 2.1.0's), `h128_from_str`, `Ledger`, `TokenInfo` (0x158 B, name at
  +0x30), `Ext` (ledger +0x48) with `is_excluded` and the track_caller `outcome`, `OutcomeSpec` / `SideMap` / `OutcomeSide`
  (32 B, token at +0x18); `fd_probe::ext::check_outcome`. Bodies are placeholders; field names are guesses.
- The names `outcome_and_token_classes`, `token_infos`, `meta`, `index` and the comment padding lines exist only to put the two
  Location operands on the #115 lines and columns (the column is the method-name start); they are not recovered names.
- Declared stand-in callees (`select.json`): the six above, `drop_in_place::<Error>`, and std's `Vec<&str>` SpecFromIterNested
  collect: #115's 0x1532ee0 (725 B, already registered as a std-only monomorphization) calls `StrSearcher::next_match` out of
  line; ours (409 B) is compiled in this crate. `pack.py` accepts a differing callee only for these names and only when the #115
  destination starts a complete FDE (directly or through its GOT slot). Every other relocation resolves equal or unverified.

## Reproduce
From the repository root: `bash research/work-items/RE-001-node115-foundation-p07-token-resolver/build.sh $TMPDIR/tr`, then
`python3 research/work-items/RE-001-node115-foundation-p07-token-resolver/pack.py $TMPDIR/tr` (writes windows.json, bodies.*,
the shard and the registry pins). Test: `python3 tools/run_tests.py --only tests/test_foundation_p07_token_resolver_115.py`.
Negative controls: `python3 research/work-items/RE-001-node115-foundation-p07-token-resolver/variants/run.py` (v0..v4; v0 is the
committed shape). All commands and outputs are in offline.log. The captured binary was never executed.

## Unknowns
- Real names of the ledger field at +0x48, the outcome types, the error variants; whether `qualified` is a closure or a function.
