# RE-006 #3915: the six MessagePack readers of TwapState, and 28 smaller state functions from the same build

Target: Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only.

## Result

34 complete unwind ranges (74,740 bytes, 17 distinct bodies) equal functions compiled from Rust at every byte
outside their relocated fields; 70,378 of those bytes are raw-equal.

While this packet waited to be merged, main registered about half of them from other packets, among them 0x30a0690.
Those windows are kept, and only the rest are registered here, under the ids `node115-re006-twr-*`. The saved
comparison still covers all 34.

| #115 functions | Bytes each | Compiled function |
|---|---:|---|
| 0x196e3a0 0x1991010 0x30a0690 0x3382be0 0x4a356d0 0x4b4cc00 | 7,037 | `rmp_serde` `any_inner` for `TwapState<M>` |
| 0x4b6ceb0, 0x4a66ab0 | 8,191, 6,372 | `any_inner` for two `HashHardQuorum<H>` instances |
| 0x358c240 | 3,478 | B-tree `bulk_push` for an outcome-deployer row |
| 0x2fc56c0, 0x1833cb0 0x2fb9f50, 0x2f99570 | 1,195, 1,135, 1,000 | byte-sequence visitors of `UserState` (spot), `UserState` (Locus) and `ReferrerState` |
| 0x59c80f0 0x59c87e0, 0x5991f00 0x59951d0 | 1,103, 1,027 | `L1Map` row visitors for per-user book state and book levels |
| 0x3655f00, 0x483e390 0x483e6e0 | 967, 843 | B-tree dedup iterator, `HashHardQuorum` visitor |
| 14 more, see `census.json` | 156 to 362 | drop glue and `BookUserState::deserialize` |

## What was found (observed in #115)

The `TwapState` reader spells its fields `u s t n e E S`. The committed harness
`RE-008-alt-user-state-rows/harness` had the third and fourth names exchanged (`n: u64, t: Time`). With those
names it already gives a 7,037-byte body that is equal outside relocations, but four one-byte string references
disagree: +0x1771, +0x178c, +0x18df and +0x194b. That is the
negative control below. In #115 the third field, `t`, is read as an integer and the fourth, `n`, goes through the
`Time` reader (0x269ee20 on the sequence path at +0xa09, 0x17ce890 on the map path at +0x1141). `fields.py`
exchanges the two names in a staged copy; no other source line changes. The JSON and MessagePack writers of the
same type (RE-006-twap-json-2d27b80, RE-006-twap-duration-391ac90) already list `u s t n e E S`.

Earlier notes had these six at 7,049 against 7,037 bytes, with the 17-byte `Time` reader inlined on both paths.
The harness of RE-008-alt-user-state-rows, a later state of the same source, leaves it called on the sequence path,
as #115 does. Which of its additional functions changes that decision was not investigated.

The spot and perp instances have identical bodies, so the body does not tell them apart. The callees do: 0x196e3a0
calls the spot `TwapSchedule` reader 0x1a255a0 and 0x1991010 the perp one 0x1abb2f0
(RE-006-order-readers-19c5200). The same table gives 0x3382be0 and 0x4b4cc00 as perp, 0x30a0690 and 0x4a356d0
as spot.

## Limits

- The type names are those of the harness. Where the label says `stand-in types`, a direct callee of #115 differs
  from the compiled one, so another type of the same layout is possible. `offline.log` prints each such callee.
  This applies to the `Option<Option<..>>` drops, the B-tree functions and the token record drops in particular.
- `TwapState` itself has two such callees: `HexBytes` (2,078 bytes in #115, 2,083 here) and `TwapSchedule` (4,905
  and 4,887). Both are rebuilt at the #115 size in RE-006-order-readers-19c5200 from another harness.
- Relocated fields are checked by kind and content (constants, jump tables, function starts, relocated data), not
  by final link address. No placement, vtable or whole-image claim. No gate change.
- The component of a window follows RE-001-node115-function-owners; dependency windows keep a `dependency` tag.

The build also reproduces the 734-byte `Half` array visitors 0x17f9a50, 0x17fa1a0, 0x47d1260 and 0x47d1740, which main
registered from another packet first. They are not listed or counted here.

## Reproduce

rustc 1.95.0 (59807616e), pyelftools, Capstone. Locked dependencies come from the repository. The final link stops
at the missing `_rjem_*` symbols after the compared objects are written.

```sh
p=research/work-items/RE-006-node115-twap-state-reader-196e3a0
(cd $p && sha256sum -c MANIFEST.sha256)
sh $p/build.sh work/twr-a
sh $p/build.sh work/twr-b
python3 -B $p/compare.py work/twr-a/objects | cmp - $p/offline.log
python3 -B $p/compare.py work/twr-b/objects | cmp - $p/offline.log
sh $p/build.sh work/twr-plain plain          # negative control: the six TwapState readers are rejected
python3 -B $p/compare.py work/twr-plain/objects | grep rejects
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet $p --verify
python3 tools/run_tests.py --only tests/test_twap_state_reader_196e3a0_115.py
```

Both fresh builds gave the same objects and the same log. `--verify` also flips one unmasked byte per window and
requires a rejection. The rejected lines of the plain build are in `control.log`.
