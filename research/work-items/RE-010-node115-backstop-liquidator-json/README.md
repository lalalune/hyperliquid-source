# JSON reader of the backstop liquidator, second copy

- Component: exchange; dependencies: none. RE-010 #3919.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `bdf0209e0c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for the field types, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (3,348 bytes, 3,065 equal without masking) equals the function that rustc 1.95.0 emits for the harness in this packet. Before this packet the range had no window in `research/catalogue/byte-coverage.json`.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x4039710..0x403a424` | 3,348 | main | `<&mut serde_json::Deserializer<StrRead>>::deserialize_struct` with the derived visitor of `BackstopLiquidator` |

Build: `harness/Cargo.toml`, package `family_b_bin`, features `json,bole,second,ballast`, 3 codegen units for the final crate, `--cfg=filler`, release profile with thin LTO and overflow checks.

## What the node shows

- `0x4039710` has two callers: `0x407fb64` in the pool reader `0x407eed0` (RE-010-node115-abci-bole-pool-json, field `b`) and `0x3ef01e0` in `SeqAccess::next_element` `0x3ef01a0`.
- Its expectation table `0x64803c0` leads to `0x36cd350`, which writes the 25 bytes `struct BackstopLiquidator` at `0x79cd12`. The struct name is read from the node.
- It reads an array or an object with two fields. The key of an object is matched in place: one byte `e` (`0x4039897`), two bytes `eh` (`0x40398b0`) or `er` (`0x40398bb`); `e` and `eh` select the first field. The duplicate-field messages name `e` (`0x7c1efa`) and `er` (`0x7c333e`).
- The first-band copy is `0x1eda470` (3,235 bytes, registered as `serde-family-b-1eda470`), a callee of the first-band pool reader `0x1f4fd20`.
- `e`: optional value through `0x451a730`. `er`: sequence through `0x3fc0a50`, which becomes an insertion-ordered hash map with the standard random keys; an absent `er` is an empty map.
- An empty map needs the two random keys of the thread. In this copy the lazy thread-local state is opened in place, twice: test of the state byte at `fs:[-1104+16]`, call of `hashmap_random_keys` (`0x5c9fd80`) through its table slot `0x64e1c98`, stores of both keys. Other code calls `0x3f11000` (`get_or_init_slow`) for that, for example the map visitor `0x4710490`.
- Panic locations are `z_vendor/serde_json/src/read.rs:570:9` and `de.rs:1838:17`, `1849:17`. The vendored serde_json 1.0.151 and 1.0.152 have `self.index += 1` at `read.rs:570`; 1.0.154 has it at line 597.

## Harness

- Crates `l` (`family_b`, record types), `u` and `b` are the harness that `RE-010-node115-abci-bole-pool-json/harness.py` stages (the one of `RE-004-node115-token-info-decoders` plus `bole.rs`), copied here with repository-relative paths. Record source is unchanged: `BackstopLiquidator { #[serde(rename = "e", alias = "eh", default)] eh: Option<Duration>, #[serde(default)] er: SeqMap<BoleToken, BackstopLiquidatorTokenParams> }`.
- Changes against that harness, all in this packet:

| Change | Reason |
| --- | --- |
| serde_json `1.0.152` (`src/global-constants/vendor`) instead of `1.0.154` | The panic locations of the node are consistent with 1.0.151 and 1.0.152, not with 1.0.154. With 1.0.154 the function has the same 3,348 bytes and the verifier rejects the location `read.rs:597:9` against `read.rs:570:9`. |
| `exch::ballast` (40 generic functions of 1,000 statements, feature `ballast`) | Build device, see below. |
| `b/src/fill.rs` (2 functions of 1,000 statements, `--cfg=filler`) | Build device, see below. |
| 3 codegen units | Build device, see below. |

## Build devices

None of these says anything about the crates or the unit count of the node. They put three things into one codegen unit before linking: the reader, `LocalKey::with` and `Storage::get_or_init_slow` of std.

- Mechanism, from the inliner remarks of rustc (`-Cremark=inline`). The numbers are from scratch builds of the staged harness with serde_json 1.0.154 and other unit layouts, not from the main build of this packet: `get_or_init_slow` is cold. Called with an unknown initial value it costs 50 against a threshold of 45 and stays a call. Once `LocalKey::with` and the key's accessor are inlined into a caller, the initial value is the constant `None`, the cost is 15 and the body is opened. That needs the definitions of both std functions in the unit of the reader before the link; a later import does not open it.
- Placement, from `-Zprint-mono-items=yes` on the main build (scratch): unit 0 holds the ballast and the other generic items of `exch` (152 items; the `Deserialize` impl of the map and its visitor are there), unit 1 the filler and 690 further items, among them the `Drop` impls of `Vec` and `RawVec`, unit 2 the reader with 900 further items, among them `LocalKey::with`, `get_or_init_slow` and the map reader `0x3fc0a50`. Both std functions keep external linkage there.
- Why the sizes: rustc 1.95.0 merges the remaining units into the N-th largest one. The ballast makes the unit of `exch` the largest, so it stays alone. The filler starts below the unit of the deserializer and takes units until it outgrows it; the unit of the deserializer takes the rest. This is my reading of the placements at filler sizes 1,000 to 4,000; only the placement above is recorded.

Controls (`control_builds.py`, one device dropped each):

| Build | Units | Reader bytes | Difference to the node |
| --- | ---: | ---: | --- |
| main | 3 | 3,348 | none outside relocation fields |
| plain16: neither device | 16 | 3,304 | `get_or_init_slow` stays a call at both sites |
| ballast16: both devices | 16 | 3,304 | not analysed |
| nofiller3: no filler | 3 | 3,561 | not analysed |
| noballast3: no ballast | 3 | 3,561 | not analysed |

## What is compared

`verify.py` is the verifier of RE-010-node115-priority-tracker-json, unchanged. For the function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, panic locations by file, line and column, string slices by text, each call or data reference to one address per symbol, the two thread-local fields as the initial-exec to local-exec relaxation at offset -1104. `cases.json` holds the bindings, `records.json` every field.

Of the 25 referenced symbols: 18 equal body, 3 different body, 3 static or table, 1 not compiled by this harness (`_rjem_sdallocx`). "Equal body" means the harness compiles the callee too and it equals the node function outside its own fields. Among them: the map reader `0x3fc0a50`, the three drops `0x3f1c440`, `0x3f20580`, `0x3f251b0`, `hashmap_random_keys` `0x5c9fd80`.

Callees whose harness body is not the one in the node (tied to the node only by their place in the caller):

| Symbol | Node address | Harness body |
| --- | --- | --- |
| `<PhantomData<Option<Duration>> as DeserializeSeed>::deserialize`, reads the optional value. The registry has `serde_core::de::impls::<impl Deserialize for Option<T>>::deserialize` there, so the node calls the reader of the option directly. | `0x451a730` | 459 bytes built, 451 in the node |
| `Deserializer<StrRead>::peek_error` | `0x3ef1a90` | 207 bytes built, 102 in the node |
| `<StrRead as Read>::parse_str` | `0x5c56b60` | 1,069 bytes built, 619 in the node |

## Not claimed

- The types behind `e` and `er` beyond what the callees and constants fix. `Duration`, `BoleToken` and `BackstopLiquidatorTokenParams` are the names of the existing harness.
- The serde_json version of the node. Its copy is `z_vendor/serde_json`, a path without a version.
- Anything about the first-band copy `0x1eda470`, the unit count and crate layout of the node, any runtime behaviour.
- `0x451a730`: the node calls a 451-byte function there; the harness has 459 bytes at that place.

## Reproduce

```
python3 -B research/work-items/RE-010-node115-backstop-liquidator-json/verify.py --rebuild --controls
```

`offline.log` has the output of that command and of `control_builds.py`. Scratch builds go to `work/hlm-target` (ignored).
