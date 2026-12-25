# RE-015-node115-chain-awsname-decoders: which unit-enum decoders read Chain and AwsName

- Component ID: constants (issues #11362 and #3909)
- Target release and full SHA-256: Linux x86-64 hl-node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data, never executed
- Source commit / reference commit: main `a863ef7f09`, replayed on `58858c70ce` (2026-12-24)
- Claim status: code comparison plus the owner that follows from it
- Scope included: every function of #115 that has the compiled body of one of six decoder forms (49 functions). Scope excluded: owners of the 35 copies that decode other enums (listed below), data windows, gates

## Question and result

`Chain` (4 names) and `AwsName` (79 names) are enums of `global_constants`. Their derived `Deserialize` code is compiled once per reader and per
crate that needs it. The outer function holds no name. It only shows how many unit variants there are, so other four-variant enums compile to the
same bytes, and the registry had these functions under four components with labels such as `ProposalCategory`, `StateMutability` and `SignatureTrackerName`.

`verify.py` follows each copy down to the field visitor, the function that compares the input with the variant names, and compares that too.
**14 of the 49 copies decode Chain or AwsName** (11,205 bytes):

| Function | Bytes | Reads | Registered before | Now |
| --- | ---: | --- | --- | --- |
| `0x14bceb0` | 3,442 | AwsName, JSON | no window | constants, new window |
| `0x14bcbe0` | 710 | Chain, JSON | dex-registry | constants |
| `0x467f590` | 684 | Chain, JSON | exchange | constants |
| `0x2674e40`, `0x57c23c0` | 684 each | Chain, JSON | action-wire | constants |
| `0x14bdc30`, `0x26900f0`, `0x4680060`, `0x57c26f0` | 565 each | Chain, MessagePack | foundation, vendored-crates | constants |
| `0x268fe60` | 643 | Chain, owned Content | constants | constants |
| `0x467fc30`, `0x57c2930` | 643 each | Chain, owned Content | action-wire | constants |
| `0x268fcc0` | 406 | Chain, borrowed Content | foundation, vendored-crates | constants |
| `0x467fec0` | 406 | Chain, borrowed Content | action-wire | constants |

The owner rule is the one in [RE-001-node115-function-owners](../RE-001-node115-function-owners/README.md): derived code belongs to the owner of the type.
In our build these functions are `<Chain as Deserialize>::deserialize`, `<AwsName as Deserialize>::deserialize` and the derived visitor's `visit_enum`, all items of `global_constants`.
This extends [RE-001-node115-chain-decoder-owners](../RE-001-node115-chain-decoder-owners/README.md), which settled three of the 49.

## Observations

- All 14 equal our compiled body outside the relocation fields, and every compiler-private table and string they reach is equal (`references` in `records.json`).
  None is raw-equal, because each has call or table operands.
- The field visitors of all 14 equal ours. `0x14bceb0` calls `0x15914c0` and `0x15903f0`, and both reach `0x14c07c0`, which compares 79 names.
- Below each of the 49 decoders exactly one name table is used. The 35 others:

| Names | Functions |
| --- | --- |
| accelerated, constitutional, ecosystem, electoral | `0x23c1930` `0x23c1bc0` `0x23c1d60` `0x241c5b0` `0x3bd70a0` `0x3bd7330` `0x3bd74d0` `0x3c31740` `0x4d69c50` `0x4d69e90` |
| borrow, supply, repay, withdraw | `0x2690330` `0x26904d0` `0x2690710` `0x269baf0` `0x3d43700` `0x3d438a0` `0x3d43ae0` `0x3d4f010` `0x57c2bc0` `0x57c2e00` |
| d, v, l, a | `0x2878430` `0x28785d0` `0x2878860` `0x28dca60` `0x468d150` `0x468d390` `0x468d530` `0x46aefe0` `0x5355940` `0x5355bd0` |
| Na, UserDisabled, ValidatorDisabled, m | `0x2b94dd0` `0x2bc44a0` `0x4440630` `0x44a0eb0` `0x5469f60` |

- Going up instead, 21 functions call an enum adapter above one of the 19 Chain and AwsName visitors: the 14, three AwsName decoders already in constants (`0x14be160`,
  `0x14be630`, `0x1773070`) and four rmp-serde `deserialize_enum` generics (`0x149ea20`, `0x17b6a40`, `0x2f35c20`, `0x478c610`), which stay with that crate.

## Why `0x14bceb0` did not match before

[RE-002-i3929-p01-api-secrets-readers](../RE-002-i3929-p01-api-secrets-readers/README.md) built the same decoder at 3,924 bytes and left it as a near miss, with `0x14bcbe0` (684 against 710).
Both target bodies keep the parsed value in memory and pass its address to `drop_in_place::<serde_json::Error>` (`0x14c4de0`). That drop function is
in two vtables of the unit (`0x63f9478` and `0x63f9498`), so the compiler could not rewrite its argument from a pointer to a value.
Adding one `unwrap` of a `serde_json` result to the unit puts the drop function into a `Debug` vtable, and both sizes and bodies match. Without it
the same harness gives 684 and 3,924 bytes again (control in `offline.log`), and 3,924 is the size of the copy in the constants unit, `0x1773070`.

Inference: the base unit of the node also unwraps or boxes a `serde_json` error. Which function does so is not known, and `unwrap_unit` in the harness is a build device, not a claim about the node.

## Effect

- 12 windows (7,120 bytes) change component and label. Ids, extents, compiled sources, evidence and relocation rows stay, and `moved-windows.tsv` keeps the old values.
- One window is added (`0x14bceb0`, 3,442 bytes).
- constants first-party windows: 58, from 44. One of the 14 (`0x268fe60`) had moved before without being counted. 38 are raw-equal and 20 equal outside relocations.
- `RE-007-node115-dex-registry-function-inventory` still counts `0x14bcbe0` in its pinned total. Its `verify.py` reports the move as drift; the next pin drops it.
- The identity gate of constants was accepted while `0x14bceb0` had no comparison. It has one now. This packet changes no gate.

## Reproduce

Python 3 with capstone 5.0.x, rustc 1.95.0. The matcher is the one of RE-002-i3929-p01-api-secrets-readers, pinned by hash in `verify.py`.

```sh
P=research/work-items/RE-015-node115-chain-awsname-decoders
python3 $P/verify.py                     # recompute from the target and bodies.bin
CARGO_TARGET_DIR=$PWD/work/t RUSTFLAGS="-C save-temps" CARGO_INCREMENTAL=0 cargo +1.95.0 build --release --offline --locked --manifest-path $P/harness/Cargo.toml
python3 $P/verify.py --generate work/t/release/deps
python3 tools/run_tests.py --only tests/test_constants_chain_awsname_decoders_115.py
```

Two builds in different target directories gave the same `records.json` and `bodies.bin`.

## Limits

- Forms under 300 bytes are not searched. Our build has a 322-byte form with no copy in the target.
- Only direct calls are followed. A decoder reached through a function pointer alone would still be in the body census, but not in the upward count.
- `Chain` and `AwsName` are our names for the types. The variant names are read from the target.
- The windows that moved keep the compiled source they had. Its symbol can name another enum with the same body.

## Next

The 35 other copies are settled as to names but not moved. By label or dependency tag, most still name another enum. `type-owners.tsv` gives BoleOperation (borrow, ...) to exchange, DexDisabledState (Na, ...) to dex-registry and
SignatureTrackerName (d, v, l, a) to consensus; GovCategory (accelerated, ...) is reviewed as action-wire. These decoders give the names, but none of
them references the text "enum X", so each move first needs a function that ties the name list to the type.
