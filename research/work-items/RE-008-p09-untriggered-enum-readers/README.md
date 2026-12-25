# RE-008-p09-untriggered-enum-readers: rmp_serde enum readers for `UntriggeredOrder<M>` in node #115

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result

Four functions (2,624 bytes) compiled from this source equal #115 at every byte outside their 13 relocated
fields, and all 6 functions they call directly that this build also emits equal the functions #115 calls at the
same places (`offline.log`). They are new windows, registered as the `vendored-crates` dependency: each is
`<&mut rmp_serde::Deserializer<ReadRefReader<[u8]>> as Deserializer>::deserialize_enum` instantiated for the
derived `UntriggeredOrder<M>` visitor.

| #115 start | Bytes | Callers (call sites, registered windows) |
|---|---:|---|
| 0x17b7a90 | 656 | 0x1afe559 (row reader 0x1afddf0), 0x27ac382 (map visitor 0x27ac270) |
| 0x17ba230 | 656 | 0x19f7ef9 (row reader 0x19f7790), 0x27b3472 (map visitor 0x27b3360) |
| 0x4788840 | 656 | 0x4be1659 (row reader 0x4be0ef0), 0x598ace2 (L1Map visit_map 0x598abd0) |
| 0x4789100 | 656 | 0x48f8a99 (row reader 0x48f8330), 0x59723d2 (L1Map visit_map 0x59722c0) |

These are the four copies of shape `2684c97698` on the vendored-crates lead list.

## What changed in the source

The harness is `RE-008-alt-order-tuple-decoders/harness` with one line changed in `l/src/book.rs`: the variant
order of `UntriggeredOrder`. That packet declared `{ s: TrailingStop, t: Trigger }` and its enum reader came
out at 638 bytes, with the two newtype arms laid out in the opposite order. In #115 the variant access helper
0x23c0380 calls the `TrailingStopOrder` struct decoder 0x1bdfae0 (registered, `fam-a-order-1bdfae0`) for
variant index 1, and the `TriggerOrder` decoder 0x18f6010 for index 0. With `{ s: Trigger, t: TrailingStop }`
(the order that RE-001-node115-residual-untriggered established for the visit_enum at 0x38b2dd0) the reader is
656 bytes and equal outside relocations. Build settings are unchanged: 16 codegen units, ThinLTO, opt-level 3,
overflow checks, CARGO_INCREMENTAL=0.

## What was checked

`compare.py` is the one from RE-008-alt-order-tuple-decoders and uses `RE-008-alt-state-decoders/census.py`:
equal length, equal bytes outside relocations, equal constants and jump tables, calls that reach a function start,
and every directly called harness function compared with the one #115 calls at the same place
(callees equal/different/elsewhere [6, 0, 1]; the one elsewhere is `_Unwind_Resume`). `plan.json` selects
the four addresses; a scan of the whole build for other unregistered equal functions found only these four.

## Not done

- The 256-byte variant access helpers 0x23c0380 / 0x23c0480 are registered on main as differing-callee copies of
  0x38b2dd0; this build also emits a 256-byte helper, but it is not registered here.
- The 710-byte enum readers of the other #115 group (RE-008-alt-order-tuple-decoders README) are not covered.

## Commands

The final link fails because the `_rjem_*` allocator symbols are not supplied. The compared objects are written
before that step.

```sh
cd research/work-items/RE-008-p09-untriggered-enum-readers/harness
CARGO_INCREMENTAL=0 CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 CARGO_TARGET_DIR=$OUT RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
  cargo +1.95.0 build --release --offline --target x86_64-unknown-linux-gnu
cd ../../../..
python3 research/work-items/RE-008-p09-untriggered-enum-readers/compare.py --check $OUT/x86_64-unknown-linux-gnu/release/deps
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet research/work-items/RE-008-p09-untriggered-enum-readers --verify
python3 tools/run_tests.py --only tests/test_p09_untriggered_enum_readers_115.py
```
