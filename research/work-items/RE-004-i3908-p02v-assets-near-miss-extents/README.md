RE-004 (#3908) assets-p02: eleven rebuilds: one match, two same-extent near misses, eight extent mismatches

Update 2026-12-25: 0x46aa760 is now matched by RE-004-node115-asset-name-index, and its window uses that packet.
0x5a22c10 and 0x5a22910 are now matched by RE-004-node115-fill-status, and their windows use that packet.

Status: partial (updated 2026-12-24). All eleven bodies were rebuilt on 2026-12-24: for the nine earlier windows only rip
displacements changed (they depend on the build directory and toolchain paths, see Reproduce); their normalized diffs are unchanged.
- 0x46dfe20 matches: 259/259 B, all 235 bytes outside its six call fields equal. The six call destinations are the
  registered IndexMap::hash, IndexMapCore::insert_full and BTreeMap::remove. It is not raw-equal: call fields are unplaced.
- 0x54ef2c0 and 0x54ef7b0 now have the target's extent but do NOT match: 12 of 1,140 non-relocation bytes differ
  (offsets 0xa2..0xad). They are registered as unmatched same-extent candidates.
- The other eight are in `comparison_mode: extent-mismatch`, which records both complete extents and no aligned-byte
  credit (tools/byte_progress.py).

| #115 extent | bytes | rebuild | normalized diff lines | harness |
| --- | --- | --- | --- | --- |
| 0x55cee20..0x55cf132 | 786 | 790 | 32 | owner |
| 0x55cf140..0x55cf452 | 786 | 790 (same body) | 34 | owner |
| 0x5a22c10..0x5a22ef0 | 736 | 749 | 55 | summarize |
| 0x5a22910..0x5a22c0b | 763 | 780 | 60 | spot |
| 0x46dfe20..0x46dff23 | 259 | 259 | 0 | ptoken |
| 0x46aa760..0x46aab78 | 1048 | 1029 | 14 | aname (component foundation) |
| 0x46afc60..0x46b0339 | 1753 | 1751 | 44 | rareq (component action-wire) |
| 0x54ef2c0..0x54ef7ac | 1260 | 1260 | 4 | close |
| 0x54ef7b0..0x54efc9c | 1260 | 1260 (own body) | 4 | close |
| 0x54e46c0..0x54e50ad | 2541 | 2566 | 262 | fee |
| 0x54e50b0..0x54e5a9d | 2541 | 2566 (own body) | 262 | fee |

0x46afc60 is since matched in `RE-005-i3912-register-asset2-content`, which replaces its window. The rebuild here is kept as
the record of the near miss; its order of the `MarginMode` variants was wrong.

Numbers come from `python3 census.py` (capstone; branch targets, rip displacements and large constants masked); the
committed run is offline.log.

Observations (from #115 disassembly):
- 0x55cee20 and 0x55cf140 are exact twins (normalized code, callees and data equal; jump tables 0x927a10 / 0x927a50 differ
  only in address). A jump table on the action variant word selects the token field; a set membership test skips the check;
  a zero user address skips it; otherwise the token record (0x158-byte stride) Option deployer at +0x142/+0x143 must equal
  the signer, else error 0xef. owners.tsv: lead component:assets (inlined-location).
- 0x5a22c10: Locations l1/src/perp_meta.rs:163:38 (unwrap), :287:28 (sub overflow), l1/src/qtys/mod.rs:831/833. Aggregates
  fill rows (stride 0x278), looks up the PerpMeta asset szDecimals, returns Ok{coin, sz, px, x} or Fail{coin, x}.
  owners.tsv: lead component:assets.
- 0x5a22910 (spot twin of 0x5a22c10, rows 0x288, triple at +0x258): Locations l1/src/spot_meta.rs:590:25 (universe
  index, panic_bounds_check), :119:33 (token unwrap, used for both pair tokens), :1055:9 (sub overflow: quote token +0x49
  minus base token +0x48), plus the same qtys alerts. SpotMeta: universe Vec<0x20-byte pair> at +0, tokens Vec<0x158-byte
  token> at +0x18. The power-of-ten table at 0x91b7c0 has 256 f64 entries built by repeated *10.0, so a u8 index needs no
  bounds check; both summarize models use that table as a const. owners.tsv: lead component:assets.
- 0x46dfe20: per pair token (base +0x18, quote +0x38) inserts into an IndexMap (hash 0x47172c0, insert_full 0x3ec9fe0) and
  removes from a BTreeSet (0x3902c90); result kinds 0x1b / 0x1c. owners.tsv has no owner for it; assets is an inference from
  the spot pair/token data it reads. Its caller 0x3c07980 is unregistered.

- 0x46aa760 (owners.tsv: lead component:foundation, rule inventory; registered under foundation): "PURR/USDC" -> Ok(0);
  '@' prefix = spot, '#' prefix = outcome, else Err(tag 0x68, name.to_string()); rest.parse::<u64>(); spot and n == 0 -> err;
  n.to_string() != rest -> err; spot needs n < 1e8; outcome gives n saturating_add 1e8 and checks >= 1e8. Result layout: u16 tag
  at +0 (Ok niche 0x1a2 = 418), payload at +8. The u16 tag store needs a variant with a byte-sized field right after the tag
  (otherwise rustc widens the tag to 8 bytes) and a niche-free payload variant (otherwise the String capacity niche is used).

- 0x46afc60 (owners.tsv: lead crate:serde, rule callers-dependency; its only caller is serialize_field::<RegisterAssetRequest2>
  0x4678940, called from Serialize for Hip3DeployAction 0x36a77e0 and its copy 0x36a9460): serde-derive Serialize of the
  first-party payload RegisterAssetRequest2 into serde ContentSerializer with the rmp_serde::encode::Error type (Ok niche
  word 0x8000000000000004; a Vec of five 80-byte (&str, Content) entries, 400 bytes). Struct name RegisterAssetRequest2 (21 B);
  fields coin (+0, NewtypeStruct UnvalidatedString around serialize_newtype_struct::<String> with name UnvalidatedCollection, 0x45a2dd0),
  szDecimals (+0x35, U8), oraclePx (+0x18, NewtypeStruct Unvalidated around 0x45a2dd0 with name DecimalString), marginTableId (+0x30,
  out of line serialize_field 0x45a8050 with the key folded and the u32 passed by value), marginMode (+0x34, UnitVariant from
  the name tables at 0x6494428 / 0x7de710). Registered as action-wire like the RE-010 payload serializers. The rebuild of the
  two callees 0x45a2dd0 (241 B) and 0x45a8050 (536 B) has 0 differing normalized lines (both already registered elsewhere).

- 0x54ef2c0 and 0x54ef7b0 (owners.tsv: lead component:assets, inlined-location) are twins that differ only in the books
  (state +0x3ad8 / +0x4648) and rows map (IndexMap at +0x968 / +0x14d8) they use; both remove from the same L1Map at +0x5d0.
  Observed: remove(user) through 0x4ddf7e0 (56-byte rows: 20-byte address and an L1Map value); on Some, force the LazyLock
  0x64f01c0 (Once 0x64f01d8; build_mode::cached_arguments in src/node115-base), then iterate the removed L1Map by value
  (VecDeque arm: 16-byte rows; BTreeMap arm: dying_next 0x51db960; iterator drop 0x56211d0, value drop 0x5643fa0). Per row:
  0x3bf61d0(state+0x80, token, books), 0x3bfa910(state+0x80, &user copy, token, 0, amount, that price pointer), then the
  same valuation as the RE-004-i3908-b6 sent/transfer functions (token 0: amount/100; else price again, 0x434f790, cap 1e16
  unless token 1 or HYPE; spot_meta.rs:119:33 bounds, qtys/mod.rs:847:1 unwrap) and row +0x10 += value/10,000 through
  IndexMap hash 0x4ef4560 / find 0x4eff000 / or_default 0x582c250, overflow alert 0x4524e40 at impl_ntl.rs:683:1.
  The harness extends the b6 harness (same State layout, stand-in call boundaries; their bodies are not claimed).

- 0x54e46c0 and 0x54e50b0 (owners.tsv: lead component:assets) are twins that differ in the clearinghouse table they scan
  (state +0x7c8/+0x7d0 against +0x1338/+0x1340); RE-001-node115-l1-quote-keys lists them with 0x2bfc4e0 as the three
  callers of the quote-key collector 0x3d71740. Observed: fee == 0 returns Ok (payer tag 0, flag at +0x28). Tokens: the sent
  token alone when quote_token_to_status (L1Map at state +0x378) gives it status 0, else 0x3d71740 (all status-0 keys in key
  order). fee > u64::MAX / 10,000 is tested once before the loop (unswitched copy: first token only, then error 0x154).
  Per token: status lookup (B-tree search inline, deque arm 0x4556d70); not status 0 gives 0x10a when the restricted Option at
  state +0x80 is None, else 0x176 if it names this token, else 0xfa; then 0x3c49360 (SpotMeta at +0x90) and 0x4217e60(fee *
  100, token, wei, 0, meta), 0x154 on None; for the sent token units + extra (0x154 on overflow; the error is built first and
  dropped through 0x5630000); 0x3bf4fa0(state +0x80, user copy, token, need) true gives Spot (tag 1: size byte fee >= 1e6,
  token, units). Else each clearinghouse row (stride 0x510) with mode word i64::MIN at +0x378 and row +0x58 == token and
  0x446bdd0(row, user copy) >= units.div_ceil(100) gives Dex (tag 2: size byte, row +0x50, that amount, units). Else push
  (token, units) (grow_one 0x43bbbf0). After the loop: 0x105 with the name of the single token tried ("USDC" for token 0,
  else token row +0x38/+0x40, spot_meta.rs:119:33) or "quote token (e.g., 1 USDC or USDT)", and the tried vector.
  The harness models the callees as stand-in boundaries (their bodies are not claimed) and the action error as the
  0x1a2-variant stand-in of RE-001-i3925-vaults-error-drop.

Known residuals (inferences from the diffs, not proved):
- owner: corrected 2026-12-24. The token range check (0xfa) belongs to the direct-token arm only (0x55cee90); the pair arm goes
  straight to the row lookup, and the pair test is `p < u64::MAX/20` outermost. The earlier source checked both arms in the loop.
  The out-of-line helper 0x543bf40 (size and align arguments) now stays out of line: `other_rows`, a build device and not
  recovered code, is a second rarely reached vec! caller with other layouts. Residual: the deployer scan. #115 counts its
  exit in items and shares that counter with the unwrap check in SpotMeta::token (test/je at 0x55cf000); the rebuild counts
  the exit in bytes (imul 0x158). Plain index ranges give the item counter but lose the check. The iterator form is inferred.
- summarize, spot: #115 merges the tag store and the +0x18 store into one exit block, so its two u64->f64 conversions stay
  scalar; the rebuild SLP-vectorizes them.
- aname: #115 keeps the outcome compare (>= 1e8) after an open-coded saturating add (sub/jb/add/cmovae); the rebuild folds
  it away, and the spot bound compiles to ja 1e8-1 instead of jae 1e8.
- ptoken (resolved): IndexMap::hash stays out of line once maps with other key widths exist (the shared byte writer is then
  not specialized to 8 bytes); the check is an inline method on the context, so the pending-set pointer is reloaded; a
  `match` on the insert result gives the target's register choice. The extra u16/u32 maps are build devices, not source claims.
- rareq: build devices, not source claims: the MessagePack writers are instantiated in the binary crate (1 codegen unit),
  as the node driver crate does; coin is the only UnvalidatedString field in a struct serialized through Content, so its
  serialize_field is inlined; Hip3Register gives RegisterAssetRequest2::serialize a second caller so it stays out of line
  without taking its address (an address-taken copy returns the sret pointer in rax, #115 does not). Residual: register
  choice in the marginMode push and in the error-path cleanup loop. #115 reloads the field Vec pointer there and calls a far
  drop_in_place::<Content> copy (0x3d90d10; landing pads use 0x46ecd10), so the drop in that loop probably comes from another
  codegen unit; the rebuild keeps the pointer in a register. Builds with 2 to 16 units in the binary crate give 1,091 B.
- close: build devices, not source claims: the removed Option lives through the loop (if let, not let-else), which gives the
  stack slots of node #115; the 20-byte key hashes with one 20-byte write and an inline Hash impl (0x4ef4560 has no length
  prefix), which lets the param pointer go straight to IndexMap::hash; the alert stand-in can unwind (as 0x4524e40 can),
  otherwise the overflow call is nounwind and the call-site table and register choice change. The bounds unwrap (SpotMeta::token) and the
  valuation are `#[inline]` while from_unsigned is not, so its unwrap keeps the separate landing pad of #115. Residual (4
  lines, both twins): the BTreeMap into_iter length select uses rsi then r8 in #115, r8 directly here. In the MIR before
  register coalescing this follows the PHI order of the iterator slots (length before back handle in #115). About 60 forms
  of the iterator were tried; `mem::take` of the ring map gives the select but swaps rcx/rdx. 0x55c2510 and 0x55c2db0 have
  the same residual.

- fee: build devices, not source claims: the fee and the size byte live in a struct passed by reference (a by-value
  struct is split by MIR and the compare is then sunk into each exit, which also lets jump threading duplicate the join
  block); the per-token conversion is a closure over the ledger reference (a &self method is simplified with
  dereferenceable and loads the restricted payload speculatively: cmov instead of node #115 branches); the state holds a
  Cell (no noalias, so the map tag is reloaded after each call as in node #115); the harness copy of L1Map::iter is
  inline(always). Residual (262 lines, 8 extra instructions): register assignment (node #115 iterates the tokens with r13,
  keeps the output pointer in r14 and spills the state; the rebuild spills the output pointer), one tail-duplicated tag test,
  and the in-loop status test (node #115 cmp 1/je, rebuild cmp 0/jne).

Reproduce: `python3 census.py --rebuild` (cargo +1.95.0, offline; vendored jemalloc/libc/cc from src/*/vendor through
relative [patch] paths; std paths remapped to /rustc/<commit> when rust-src is installed). `python3 census.py` verifies the committed bodies only.
Two rebuilds from clean target directories with an empty CARGO_HOME gave identical bodies.bin and records.json. The linked
displacements depend on the build directory path (TMPDIR), so another path changes those bytes and the digests, not the code.
Unknowns: the real source module and names of these functions (RegisterAssetRequest2 and its field names are #115 strings); the codegen-unit layout that keeps the callees above
out of line (see RE-012 cgusim). Names in the harnesses are invented.
