# RE-004 #3908: spotSend's token lookup and amount helper, run from #115 bytes

- Component ID: `assets` (issue #3908, remaining-work item "Follow one spot amount through #115":
  the metadata lookup step)
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (emulated #115 bytes) plus differential comparison with `hl-node`'s
  `spot_send::token_index` and `spot_send::send`
- Scope included: the token-name lookup `0x46dbba0` (FDE `0x46dbba0..0x46dc0ac`, 1,292 B) with
  every function it reaches, and spotSend's amount helper `0x2c00460` (FDE `0x2c00460..0x2c007dd`,
  893 B) end to end. Excluded: the body `0x2bfd360` (a stand-in records the request), the
  hashed variants of the metadata maps, byte identity and window registration. No gate change.
- Follows [RE-004-i3908-spot-amount-text-to-units](../RE-004-i3908-spot-amount-text-to-units/README.md),
  which left the token row as a parameter.

## Method

[emulate.py](emulate.py) runs the target's bytes in the shared interpreter `tools/x86_115.py`
through the machine of the sibling packet: only libc (`memcpy`, `memmove`, `memset`, `bcmp`,
`memcmp`) and the allocator (jemalloc `malloc` `0x6355830`, `sdallocx` `0x635de30`) are served by
Python. The captured binary is never executed.

The spot metadata (exchange `+0x90`) is built in emulated memory, in four configurations
([fixtures.tsv](fixtures.tsv)): `plain` (10 rows, 11 identifiers, one of them pointing at index 42),
`full` (the same, plus index 9 in the exclusion set and outcome 7 with sides at indices 3 and 4),
`one` (only `USDC`), `none` (no rows).

| Metadata field (offset from exchange +0x90) | Layout used | Reader |
| --- | --- | --- |
| `+0x20`/`+0x28` token rows | `0x158`-byte rows: name pointer/length `+0x38`/`+0x40`, decimals byte `+0x49` | `0x46dbcd9`, `0x2c00519` |
| `+0x268` identifiers | `i64::MIN` selects the B-tree; root `+0x270`, height `+0x278`; leaf keys `[u8; 16]` at `+0`, values at `+0xb8`, length `u16` at `+0x112`, keys compared big-endian (`bswap`) | `0x3c49540` |
| `+0x48+0x1b8` excluded indices | B-tree leaf of `u64`: keys `+8`, length `+0x62` | `0x3c07600` |
| `+0x48+0x98`/`+0xa0` outcomes | entries of `0xa0` bytes, count 0 or 1: key `+0x98`, side-0 index `+0x18`, side-1 index `+0x38` | `0x3c06c10`, `0x3c068c0` |

Two calls are served outside `x86_115`, both recorded as tooling blockers: `x86_115` has no
`pinsrw` (`0x46dbe43`, `66 42 0f c4 04 46 01`, used to print an outcome number of four or more
digits), which this packet decodes through the shared `movd` form and executes locally; and it has
no 128-bit multiply, so `0x421e9d0` runs in the vetted evaluator of
`tools/decimal_amount_scaler_115.py` on the decimal, mode and digits that the #115 caller passes.
`tools/` is unchanged.

Corpus: 66 names x 4 configurations for the lookup ([lookup.tsv](lookup.tsv), 264 rows); 13 names
x 19 amount texts x 4 configurations x switch off/on for the helper, plus 4 rows for the success
and error tails ([helper.tsv](helper.tsv), 1,980 rows).

## Observations (emulated #115 bytes)

Lookup `0x46dbba0(name, len, metadata) -> (found, index)`:

- The name is split at `:` (`0x167ff90`, `0x1532ee0`). With exactly two parts, the second is read
  by `0x5bb84d0`: an optional lowercase `0x`, then exactly 32 hexadecimal digits of either case;
  space, tab, CR and LF are skipped anywhere, also right after the colon. `0X`, a `+`, 31 or 34
  digits are refused. The identifier is looked up at `+0x268`; an index in the exclusion set
  (`0x3c07600`) is a miss; the row is then taken with `Option::unwrap` (`0x46dbcd3`, Location
  `0x64768d8` = `l1/src/spot_meta.rs:119:33`), and the first part must equal the row name
  byte for byte. An identifier pointing beyond the rows panics there (`X:0x7f..7f` in `plain`).
- Any other split (no colon, or two or more colons) uses the whole text: `USDC` gives 0 and
  `PURR` gives 1 without looking at the rows (also in `none`); other names of four bytes miss.
- `outcomeToken<n>`: `n` is parsed as a `u64` (a leading `+` is accepted, overflow misses),
  printed again and compared with the text, so `+70`, `070`, ` 70` miss. `n = 10k + side` with
  side 0 or 1; `k` must be an outcome key (`0x3c06c10`, error `0xfc` otherwise), and the index is
  the side's word of the entry (`0x3c068c0`): `outcomeToken70` -> 3, `outcomeToken71` -> 4,
  `outcomeToken72` and `outcomeToken80` miss.

Helper `0x2c00460`, in this order (`helper.tsv`):

1. `0x108` if the byte at exchange `+0x42ac` is set, before the lookup (988 rows).
2. `0x107` on a miss. The error carries an owned copy of the name (capacity = length, a new
   buffer); the emulation checks the copied bytes.
3. The amount text through `0x43099f0`; its error is returned whole (`0xb0`).
4. The row bound at `0x2c00513`: also `Option::unwrap` at `l1/src/spot_meta.rs:119:33`
   (GOT `0x64df830` -> `0x1680c10`), not an index panic. `PURR` in `one` and `USDC`/`PURR` in
   `none` reach it once the amount parses.
5. Row byte `+0x49` and tolerant mode (`edx = 1`) into `0x421e9d0`; its refusal `0xac` is returned.
6. The request to `0x2bfd360`: time `Option<u64>` (`1`, time) at `+0`, kind 3 at `+0x10`, token
   index `+0x20`, units `+0x28`, zero `+0x30`, sender `+0x88..+0x9c`, receiver `+0x9c..+0xb0`,
   byte 0 at `+0xb0`. On `0x1a2` the success value's buffer is freed (`sdallocx(ptr, cap, 0)`)
   and the helper returns `0x1a2`; any other answer is copied back whole (`0x70` bytes).

Outcome mix: 143 requests, 589 `0x107`, 57 `0xb0`, 113 `0xac`, 86 panics, 988 `0x108`.

Correction to the sibling packet and to `RE-001-node115-loc-edge-2c007c2`: the exit at `0x2c007c2`
is `Option::unwrap_failed`, so the source reads the row with `get(index).unwrap()`. The same
Location operand in `0x46dbba0` suggests one inlined accessor at `spot_meta.rs:119` (inference).

Order in the whole spotSend path (static, not emulated; `STATIC` in emulate.py checks the bytes):
the helper parses the amount before its row bound, but its caller has taken the same row
earlier. The dispatcher `0x2c09980` calls the lookup at `0x2c09c78`, and the token key of the
first admission pass `0x2c202b0` (FDE `0x2c202b0..0x2c206ab`) compares the index with
`[r14+0xb8]` at `0x2c20572` and panics at `0x2c2068d` with the same Location. So in spotSend a
hit beyond the rows panics whatever the amount; the helper's `0xb0` for such a hit (9 rows) is
reached only by calling the helper directly. The sub-account caller `0x2c034fa` was not examined.

## Comparison with hl-node

`src/hl-node/src/spot_send.rs` tests read the three TSV files:

- `token_names_resolve_as_0x46dbba0_and_0x2c00460`: 261 of 264 lookup rows agree with
  `token_index` (a hit beyond the rows counts as the helper's panic). The 3 others are the `full`
  rows for state hl-node does not store: `EXCL:<id 9>` (excluded in #115) and
  `outcomeToken70`/`71`. The test pins exactly these three.
- `spot_send_amounts_reach_the_body_as_in_0x2c00460`: 741 of 741 helper rows (switch off,
  configurations `plain`, `one`, `none`) agree with `send`: the tag, or the token and units credited
  to the receiver, or an error that refuses the block where #115 panics. For a hit beyond the rows
  the expected result is the dispatcher's panic (above); 9 of these rows differ from the helper
  alone, and the test counts them.

Fix: `token_index` returned `Ok(None)` (tag `0x107`) for an identifier whose index is beyond the
rows; #115 panics in `0x46dbba0`. It now returns an error. Without the fix both tests fail on
`X:0x7f..7f` (hl-node answered `0x107`; offline.log).

## Controls

`emulate.py --self-test` patches 13 target bytes in memory; each changes the emitted rows or halts
a check: in `0x46dbba0` the two-part count (`0x46dbc10`), the `USDC` word (`0x46dbd0e`), the `PURR`
index (`0x46dbd20`), the name-length test (`0x46dbce9`), the exclusion test (`0x46dbccd`), the side
limit (`0x46dbfb3`), the side stride (`0x46dbfbc`), the row bound (`0x46dbcd4`); in `0x2c00460` the
switch (`0x2c0047e`), the decimals offset (`0x2c0052b`), the scaler mode (`0x2c0053a`), the row
bound (`0x2c00514`) and the request kind (`0x2c005c3`).

## Reproduce

```sh
P=research/work-items/RE-004-i3908-spot-send-token-row
python3 $P/verify.py
python3 -m unittest tests.test_assets_spot_send_token_row_115 -v
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --lib spot_send
(cd $P && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) holds the outputs. Python 3.12.3, rustc 1.95.0.

The counts above are from before [RE-004-i3908-spot-token-actions-block](../RE-004-i3908-spot-token-actions-block/README.md). hl-node has since stored freeze sets, outcome tokens and the switch,
and 262 lookup rows and 1,938 helper rows are compared.

## Limits and next step

Only B-tree leaves (height 0) and zero or one outcome entry are built; the hashed variants
(`+0x268` not `i64::MIN` -> `0x4553d60`; two or more outcomes -> `0x47172c0`/`0x3ed2280`) are not
run. The scaler's error payload is not compared, only its tag. hl-node does not store the spot-send
switch, the exclusion set or outcome tokens, so those rows are recorded but not compared. Next:
run `0x2bfd360` itself on the request recorded here, so the hold check (`0x3bf4fa0`, `0x106`) and
the two balance updates come from the target as well.
