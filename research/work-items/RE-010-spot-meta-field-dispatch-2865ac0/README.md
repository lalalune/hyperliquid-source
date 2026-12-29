# RE-010 — SpotMeta serde field-name dispatcher at `0x2865ac0`

**0/2463 differing bytes** on Linux x86-64 node #115 after placing 1
ELF `R_X86_64_PC32` relocation field(s) in the function. The raw `rustc`
function differs in 4/2463 bytes before placement.
The contiguous jump-table block at `0x5f8124` (`0x5f8124` (34 slots, len 3..=36)) matches
**0/136 differing bytes** across all 34 slots after
placement. The [offline log](offline.log) records 7 passing Rust
tests and two rejected one-byte corruptions.

Base commit `bdf0209e0c6575b86b7744231799e5ca62c6ec45`.
The byte-exact claim covers [`target_fn`](src/main.rs) and its jump table(s).
Rust names and types are inferred. The opaque alternative models an indirect
return; this function only writes the two bytes of `Parsed`.

## Behavior and evidence

| Inferred `Field` | Accepted name(s) | Result bytes at +0, +1 |
| --- | --- | --- |
| `SpotInfos` | `spot_infos` | 9, 0 |
| `TokenInfos` | `token_infos` | 9, 1 |
| `TokenIdToToken` | `token_id_to_token` | 9, 2 |
| `CanonicalTokens2` | `canonical_tokens2` | 9, 3 |
| `AllowDuplicateTokenNames` | `allow_duplicate_token_names` | 9, 4 |
| `TokenToApproxUsdcPxs` | `token_to_approx_usdc_pxs` | 9, 5 |
| `LiquidBaseTokens` | `liquid_base_tokens` | 9, 6 |
| `TokenNameToCanonicalDeployer` | `token_name_to_canonical_deployer` | 9, 7 |
| `TokenToFirstTimeEnabledAsQuote` | `token_to_first_time_enabled_as_quote` | 9, 8 |
| `LiquidQuoteTokens` | `liquid_quote_tokens` | 9, 9 |
| `QuoteTokenToStatus` | `quote_token_to_status` | 9, 10 |
| `Outr` | `outr` | 9, 11 |
| `Ta2` | `ta2` | 9, 12 |
| `Dtl` | `dtl` | 9, 13 |
| `Ignore` (default) | any other input | 9, 14 |

## Frame and RELA verification

[compare.py](compare.py) follows `.eh_frame_hdr+0x3e894` to
`.eh_frame+0xbbf64`. The FDE covers `[0x2865ac0, 0x286645f)`,
matching the 24-byte `zR` CIE with empty augmentation (no LSDA, no
`.gcc_except_table`).

| Section and field | PC32 symbol | Addend | Symbol VA |
| --- | --- | --- | --- |
| `.text.target_fn` +0x14 | `.rodata.target_fn` | -4 | `0x5f8124` |
| `.rodata.target_fn` +4i (i = 0..33) | `.text.target_fn` | subtable target + 4i | `0x2865ac0` |
| `.eh_frame` +0x20 | `.text.target_fn` | 0 | `0x2865ac0` |

| Input | SHA-256 |
| --- | --- |
| Node #115 | `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` |
| Raw rustc function | `dbddfedbfc06e203e3bad6fa59ffb12323fca9113cbbce05f71994f82c8667c7` |
| Target and placed function | `d87e59317d43c0c94b9e566fec1eb88121de911ff0cd610eba10bf6f4fcbcaeb` |
| Target and placed jump table(s) | `1ebb97f9e0cd6cb14bc73422cd85ff72ca8f63f1f9dacf5d50f2a82129681350` |

## Offline reproduction

```sh
sha256sum -c MANIFEST.sha256
python3 replay.py verify /tmp/neon_758_hl/hl-node
```
