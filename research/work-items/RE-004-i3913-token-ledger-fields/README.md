# RE-004: What are the #115 user token ledger at +0xa0, its six cell words and its u64 key?

- Component ID: `fees` (RE-004), issue [#3913](https://github.com/lalalune/hyperliquid-source/issues/3913).
- Target release and full SHA-256: Linux x86-64 node #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: main `fe289137ca` at packet start (after
  `../RE-004-i3913-referral-ledger-writers`, merged as #12320).
- Claim status:
  - **observation**: instruction bytes, FDE extents, RIP-relative field-name strings, the dataflow
    results and every interpreted output in [cases.tsv](cases.tsv);
  - **inference**: reading the wire keys as the source field names, and the words "token",
    "base" and "quote";
  - **unresolved**: listed under Results.
- Scope included: the open question of `../RE-004-i3913-referral-ledger-writers`, "what the key
  denotes", and the names of the ledger and its cell words. Functions read or run:
  - the JSON serializers of the fee tracker (`0x3c1cf50`), its `user_states` value (`0x3c1ca20`),
    the `"T"` field (`0x4655f10`, `0x4638270`) and the ledger cell (`0x3c1df50`);
  - the Clearinghouse serializer `0x2750910` and its `meta` serializer `0x2924270`;
  - the spot meta serializer `0x3c43ae0` and the `SpotInfo` serializer `0x3c434c0`;
  - the key paths in the perp writer `0x44896f0` and the spot caller `0x3c10000`.
- Scope excluded: the key of the distributor `0x3c1ae50` (it passes `0x8(%rsp)` at `0x3c1b287` and
  `0x3c1b310`; not traced); the three key-0 transfers; the readers of words 2 to 5; the rmp
  serializers of the same types; byte identity.

Coordinates are ELF virtual addresses. An FDE range is an unwind extent, not a source boundary.

## Reproduce

From the repository root, Python 3.12 with capstone 5.0.7, Rust 1.95.0:

```sh
python3 -B research/work-items/RE-004-i3913-token-ledger-fields/verify.py
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml --test token_state_json_emulation
(cd research/work-items/RE-004-i3913-token-ledger-fields && sha256sum -c MANIFEST.sha256)
```

`verify.py` never executes the binary. It takes about 4 seconds with the controls. `--write`
regenerates `cases.tsv`, which the Rust test reads; without it the file must equal the
regenerated text. [offline.log](offline.log) holds both outputs.

## Evidence

### 1. Field names (static; 20 FDE extents, 70 byte facts, 21 name strings)

Each name below is the string loaded by the RIP-relative `lea` at the given address. The offset
is the register or `lea` that supplies the value pointer to the field writer.

| Serializer | Offset | Wire key | Instructions |
| --- | --- | --- | --- |
| FeeTracker `0x3c1cf50` | `+0xb0` | `user_states` | `0x3c1d06f`, `0x3c1d076`, call `0x464f440` (value `0x3c1ca20` at `0x464f76d`) |
| FeeTracker `0x3c1cf50` | `+0x138` | `collected_builder_fees` | `0x3c1d133` → `0x3d2d4e0` (`0x3d2d4e8`) |
| user value `0x3c1ca20` | `+0` / `+0x80` / `+0xa0` / `+0xc0` / `+0xc4` | `F` / `m` / `T` / `l` / `r` | `0x3c1cb9f` / `0x3c1cbfb` / `0x3c1ca77`+`0x3c1cc94` / `0x3c1cc1f` / `0x3c1cb56` |
| ledger cell `0x3c1df50` | `+0` `+8` `+0x10` `+0x18` `+0x20` `+0x28` | `V` `U` `C` `r` `F` `T` | `0x3c1e03f`, `0x3c1e0ab`, `0x3c1e0e1`, `0x3c1e11b`, `0x3c1e155`, `0x3c1e18f` |
| Clearinghouse `0x2750910` | `+0` / `+0x4e0` | `meta` / `usdc_ntl_scale` | `0x27509ad` → `0x2924270`; `0x2750c6f` → `0x282d660` (`0x282d668`) |
| meta `0x2924270` | `+0x58` | `collateralToken` | `0x292433d`, `0x2924341` |
| spot meta `0x3c43ae0` | `+0` / `+0x288` / `+0x328` / `+0x340` | `spot_infos` / `token_to_approx_usdc_pxs` / `liquid_base_tokens` / `liquid_quote_tokens` | `0x3c43b40` / `0x3c43c3e` / `0x3c43c60` / `0x3c43cbe` |
| `SpotInfo` `0x3c434c0` | `+0` | `tokens` (two u64, `0x464b7f0` and `0x464b8e3` call the u64 formatter `0x4301950`) | `0x3c43526` |

The `"T"` writer `0x4655f10` reads the ledger as the deque or B-tree of 56-byte rows
(`0x4655fc4` `imul $0x38`) that the writers of `../RE-004-i3913-referral-ledger-writers` fill.
The sequence writer `0x4638270` formats each key with `0x4301950` (`0x4638586`) and each cell
with `0x3c1df50` (`0x463866d`).

### 2. Where the key comes from (dataflow; 13 queries, 2 of them controls)

`verify.py` sweeps each FDE with capstone, follows direct branches (it rejects any indirect jump)
and tracks which definition each register and each `[rsp+disp]` slot holds. A 64-bit `movq`
copies the definition; any other write makes a new one; a call replaces the caller-saved
registers. Callee writes through escaped stack pointers are not modelled.

- **Perp writer `0x44896f0`.** At `0x4489862` (`movsd 0x4e0(%r13)`) and at `0x4489b3e`
  (`movq 0x58(%r13),%r12`, the key passed in `rdx` to `0x3c1a3f0` at `0x4489b71`), `r13` holds the
  entry `rdi` on every path. The `0x44897a0` path overwrites the low byte of `r13` and restores it
  at `0x44897eb`; the control query at `0x44897ce` correctly reports it unknown there.
  With the names above, the first argument is a Clearinghouse (`+0x4e0` is `usdc_ntl_scale`), and
  the key is `meta.collateralToken`.
- **Spot caller `0x3c10000`** (first argument A; the spot meta starts at A+0x10, which
  `0x3c10047` passes as the scaler context). Both credit keys (`0x3c1082f`, `0x3c10939`, loaded
  from `[rsp+0x48]`) hold the value loaded at `0x3c1064e`: word 1 (`+8`) of row `index << 5`
  (`0x3c10052`) of the 32-byte row table at A+0x18. The `spot_infos` writer `0x4645480` reads the
  vector pointer at `+8` and the length at `+0x10` (`0x46454a6`, `0x46454aa`), so A+0x18 is the
  `spot_infos` pointer and A+0x20, the bound the index is checked against (`0x3c10024`), its
  length. The index is the fill's `+0x258` word (`0x3c1001d`). Word 1 of the row is `tokens[1]`. The same word is tested against the set at A+0x350 = spot meta +0x340,
  `liquid_quote_tokens` (`0x3c10056`, `0x3c1006c`); word 0 (`tokens[0]`) is tested against A+0x338 =
  `liquid_base_tokens` (`0x3c1021b`). The 4-byte store at `0x3c10c05` kills the slot; the control
  query at `0x3c10f82` reports it unknown.

### 3. Interpreted output (86 cases, [cases.tsv](cases.tsv))

`0x3c1df50` (77 cells) and `0x4655f10` (9 ledgers) run as target code on a
`serde_json::Serializer<&mut Vec<u8>, PrettyFormatter>`-shaped state (writer, indent string,
depth, has-value flag). Ten functions and 1,092 distinct instructions run. Hooked: only memcpy
(`0x64df508`) and the panic slots; the output vector has room, so a reserve call (`0x43bd910`)
would stop the case, and none did. Every output equals the independent model in `verify.py`:

- a cell is an object with the keys `V`, `U`, `C`, `r`, `F`, `T` in that order, each written only
  when its word is not 0; an all-zero cell is `{}`. All 64 zero/non-zero patterns, ten edge
  values (9, 10, 99, 100, 9,999, 10,000, 10^8 - 1, 10^8, 2^63, 2^64 - 1) and three depths agree;
- `"T"` is a sequence of `[key, cell]` pairs: deque rows from the head, including a wrapped and a
  full deque; B-tree rows in ascending key order (trees of 12 and 40 rows); `[]` when empty;
  a leading `,` after an earlier field.

Controls: each of 6 one-byte mutations changes the outputs: `U` reads word 2 (`0x3c1e0ae`), `T`
reads word 4 (`0x3c1e192`), `V` written under the name `U` (`0x3c1e033`), the `U` zero test
inverted (`0x3c1e05d`), the empty-cell test inverted (`0x3c1dff8`), 48-byte deque rows
(`0x4655fc7`).

## Implementation and comparison

- New `src/node115-fees/src/token_state.rs` (MIT, independently written): `UserTokenState` with the
  six named words, `WIRE_KEYS`, `write_pretty` (the `0x3c1df50` object) and
  `write_ledger_field_pretty` (the `0x4655f10` entry). `referral_volume.rs` and
  `token_ledger.rs` are unchanged; their word 0 is `V`.
- New test `src/node115-fees/tests/token_state_json_emulation.rs`: the Rust writers reproduce all
  86 interpreted outputs byte for byte (77 cells, 9 ledgers, 2 of them trees). A swapped `U`/`C`
  order is refuted by the `mask 3f` case.

## Results and limitations

| Measure | Value |
| --- | --- |
| Static | 20 FDE extents, 70 byte facts, 21 field-name strings |
| Dataflow | 11 key-path queries hold, 2 controls unknown as expected |
| Cases | 86 (77 cells, 9 ledgers), outputs SHA-256 `0af50faaf4eede3e6becf099f9c29b855769b205b755e597193963d3fa0877bd` |
| Target code run | 10 functions, 1,092 distinct instructions |
| Model agreement | 86 / 86 (Python model), 86 / 86 (Rust) |
| Controls | 6 / 6 instruction mutations |
| `cases.tsv` SHA-256 | `e7ef6d136eeb9822df4cc5e809a69019c9b2179246b6d579e20a179efc418e33` |

No progress gate is requested. This packet adds no byte window and makes no identity claim.

Answer to the earlier open question: the ledger key is a token index. Perp fills credit
`meta.collateralToken` of the fill's Clearinghouse; spot fills credit `tokens[1]` of the spot
pair, the token checked against `liquid_quote_tokens`. Calling `tokens[1]` the quote token is an
inference from that check and from the field name.

Unresolved:

- The source names behind the one-letter keys. `V` is the volume word the referral selector sums;
  `U` is credited together with `collected_builder_fees`; `C`, `r`, `F` have no interpreted
  writer here, and `T` is the word the key-0 transfers add to `U`.
- The distributor key (`0x3c1ae50`, `[rsp+8]`) and the record that the key-0 transfers
  `0x2bed270`/`0x54c6f10`/`0x54c7b10` read are not traced.
- The dataflow assumes callees do not write the caller's `[rsp+0x48]` through an escaped pointer.
  The interpreted caller replay of `../fees-credit-caller-115` observed the same key.
