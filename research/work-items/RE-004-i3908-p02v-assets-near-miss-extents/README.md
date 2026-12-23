RE-004 (#3908) assets-p02: six near-miss rebuilds registered as extent-mismatch comparisons

Status: partial. None of these windows is byte-equal; each is registered in `comparison_mode: extent-mismatch`, which
records both complete extents and no aligned-byte credit (tools/byte_progress.py).

| #115 extent | bytes | rebuild | normalized diff lines | harness |
| --- | --- | --- | --- | --- |
| 0x55cee20..0x55cf132 | 786 | 759 | 84 | owner |
| 0x55cf140..0x55cf452 | 786 | 759 (same body) | 86 | owner |
| 0x5a22c10..0x5a22ef0 | 736 | 749 | 55 | summarize |
| 0x5a22910..0x5a22c0b | 763 | 780 | 60 | spot |
| 0x46dfe20..0x46dff23 | 259 | 207 | 45 | ptoken |
| 0x46aa760..0x46aab78 | 1048 | 1029 | 14 | aname (component foundation) |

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

Known residuals (inferences from the diffs, not proved):
- owner: #115 calls exchange_malloc (0x543bf40) out of line in the pair arm; the rebuild inlines it, which renames r14/r15.
- summarize, spot: #115 merges the tag store and the +0x18 store into one exit block, so its two u64->f64 conversions stay
  scalar; the rebuild SLP-vectorizes them.
- aname: #115 keeps the outcome compare (>= 1e8) after an open-coded saturating add (sub/jb/add/cmovae); the rebuild folds
  it away, and the spot bound compiles to ja 1e8-1 instead of jae 1e8.
- ptoken: #115 calls IndexMap::hash out of line (promoted .llvm. symbol); the rebuild inlines it.

Reproduce: `python3 census.py --rebuild` (cargo +1.95.0, offline; vendored jemalloc/libc/cc from src/*/vendor through
relative [patch] paths). `python3 census.py` verifies the committed bodies only.
Unknowns: the real source module and names of all four functions; the codegen-unit layout that keeps the callees above
out of line (see RE-012 cgusim). Names in the harnesses are invented.
