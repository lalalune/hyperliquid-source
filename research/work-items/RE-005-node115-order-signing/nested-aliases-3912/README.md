# RE-005 #3912 · Remaining nested order map spellings

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `63ef0c9e6132b700069bcbc9e94d102f6a56264d`. The action-wire sources
and parent fixtures remained unchanged through `432bf79d6e7fe10a6a022f9ce7d14f1ed4486f55`.

## Static evidence

The [earlier caller trace](../limit-px-3924/README.md) identifies the
batchModify, modify and order paths. The [replay](reader.log) verifies
their final direct calls at 0x20bec59, 0x20c9e24 and 0x21f200d into
the same .text FDE [0x205bdd0, 0x205e2a2). For key tag 15, table
0x5dd1fc leads to 0x205c163. Table 0x5dd238 uses length minus one.
Single bytes reach 0x5dd260 indexed by byte minus 0x61.

| Keys | Short branch | Long comparison | Field | Value branch | Duplicate branch |
|---|---|---|---:|---|---|
| r, reduceOnly | 0x205c914 | 0x205c258 | 4 | 0x205c48a | 0x205d8d8 |
| t, orderType | 0x205c8ff | 0x205c33b | 5 | 0x205c704 | 0x205d93d |
| c, cloid | 0x205c906 | 0x205c215 and 0x205c37d | 6 | 0x205c7d8 | 0x205d9a2 |

The five-byte arm tests i before c. A mismatched suffix or a failed
comparison in the nine- and ten-byte arms goes to 0x205c3bb (tag 7).
Both accepted spellings store the same byte at rsp+0x41. Dispatch via
0x5dd2b0 therefore shares the occupancy check and value conversion.
The three occupied branches point to r, t and c respectively and to
the duplicate-field template at 0x43351a.

The tag-zero reduce-only value reaches rsp+0xa0. Tag 9 after calls to
0x1ff3420 and 0x200d210 selects the order type and optional client ID
success paths. The latter stores a flag at rsp+0xb8 and 16 bytes at
rsp+0x1a0. The check at 0x205ce36 converts an absent slot (2) to flag
zero. Output stores include the type byte at +0x39, reduce-only at
+0x45 and the client ID flag and data at +0x46 and +0x47.

## Change and boundaries

Standalone `OrderAction::decode` uses the existing alias-span check for
these three fields. Only the consumed nested map keys can differ from
canonical output. Compact inputs and writers retain their existing format.
`NamedAction::parse` and canonical body readers leave alias tracking off.
The hl-node block planner calls the strict named parser first, so this
change makes no claim about admission of long keys to a block.

[Before](before.log) ran the new tests against the original orders.rs.
The first long reduce-only key on modify case 1 failed. [After](after.log)
covers modify, two- and three-row batches and placement, both order types,
optional IDs, all three spellings in combination, canonical output and
strict named parsing. Thirteen negative cases include case changes, bad
value encodings, key substitution, duplicates in either order, TWAP and
cancel-by-client-ID. These controls bound the Rust reader. Native handling
of unknown fields, arbitrary key order, alternate encodings and error
precedence remain open. No signing, captured execution or registry changes.

## Offline replay

Use Python 3.14 with Capstone 5.0.7. All addresses are ELF VAs. Selected
instruction and table bytes are unmasked. Test logs omit local paths and
Cargo cache wait lines. Run from the repository root.

```sh
p=research/work-items/RE-005-node115-order-signing/nested-aliases-3912
python3 -B "$p/replay.py" > work/order-keys-3912.log
cmp "$p/reader.log" work/order-keys-3912.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
export CARGO_PROFILE_TEST_DEBUG=0 CARGO_INCREMENTAL=0
cargo +1.95.0 test --manifest-path src/action-wire/Cargo.toml --locked --offline \
  --test order_signing -- nested_ limit_px_ orders_require_exact \
  order_aliases_asset_stays order_aliases_require
```
