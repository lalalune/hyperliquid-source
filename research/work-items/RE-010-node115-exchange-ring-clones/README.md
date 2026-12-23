# Ring clones of the exchange state: TWAPs, reserves, outcome templates and oracle medians

- Component: foundation; dependencies: rust-alloc, rust-core. Issues: #3919 #11390 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `a8fb7f924b`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 11 complete functions of the node (11,445 bytes, 10,971 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x4508840` | 444 | token | `alloc (rustc 1.95.0) <vec_deque::Iter<(Token, Aqav2TokenInfo)> as Iterator>::fold, the row walk of VecDeque::clone` |
| `0x4fe25f0` | 900 | rings | `core (rustc 1.95.0) <Cloned<vec_deque::Iter<(Spot, Option<hyperliquidity::Range>)>> as Iterator>::try_fold, the row walk of VecDeque::clone` |
| `0x58330d0` | 1,215 | template | `alloc (rustc 1.95.0) <VecDeque<(TwapId, WaitingTwap)> as Clone>::clone, first copy` |
| `0x583e3c0` | 1,153 | template | `alloc (rustc 1.95.0) <VecDeque<(ReferenceOracleKey, MedianStreamTracker<Px>)> as Clone>::clone` |
| `0x58406f0` | 1,233 | template | `alloc (rustc 1.95.0) <VecDeque<(BoleToken, Reserve)> as Clone>::clone` |
| `0x584d630` | 1,163 | template | `alloc (rustc 1.95.0) <VecDeque<(TwapId, TwapState)> as Clone>::clone, first copy` |
| `0x5853390` | 1,203 | template | `alloc (rustc 1.95.0) <VecDeque<(TemplateId, Template)> as Clone>::clone` |
| `0x58556c0` | 1,215 | template | `alloc (rustc 1.95.0) <VecDeque<(TwapId, WaitingTwap)> as Clone>::clone, second copy` |
| `0x5856d40` | 1,163 | template | `alloc (rustc 1.95.0) <VecDeque<(TwapId, TwapState)> as Clone>::clone, second copy` |
| `0x5946460` | 406 | book | `core (rustc 1.95.0) drop_in_place::<Book<SpotMarket>>, one half pair, two order indexes, the order list and the user map (the PerpMarket instance has ` |
| `0x5b54240` | 1,350 | cloid | `alloc (rustc 1.95.0) <[indexmap::Bucket<User, UserCloidTracker>] as SpecCloneIntoVec>::clone_into` |

Builds: `rings` is `harness/Cargo.toml`, 3 units, flags `['--cfg=w1', '--cfg=f1']`; `template` is `harness/Cargo.toml`, 4 units, flags `['--cfg=b1', '--cfg=w1', '--cfg=f1', '--cfg=f3']`; `token` is `harness/Cargo.toml`, 3 units, flags `['--cfg=v1', '--cfg=v2', '--cfg=b1', '--cfg=b2', '--cfg=q1', '--cfg=q2', '--cfg=w1', '--cfg=s1', '--cfg=c1', '--cfg=f0', '--cfg=f1', '--cfg=f2', '--cfg=f3']`; `book` is `harness/Cargo.toml`, 9 units, flags `['--cfg=v1', '--cfg=q1', '--cfg=w1', '--cfg=c1', '--cfg=f1']`; `cloid` is `harness/Cargo.toml`, 6 units, flags `['--cfg=v1', '--cfg=b1', '--cfg=b2', '--cfg=q1', '--cfg=q2', '--cfg=s1', '--cfg=c1', '--cfg=f0', '--cfg=f1', '--cfg=f3']`.

## What the functions do

They belong to the clone tree of the exchange state. `VecDeque::clone` copies the small form of an ordered map (a sorted ring of rows,
`L1Map`): it reserves the exact length, walks both slices of the ring and stores each cloned row through `write_iter`.

| address | bytes | row | callers seen in the node |
| --- | ---: | --- | --- |
| 0x58330d0 | 1,215 | (TWAP id, waiting TWAP), 0x5619a90 clones a row | walks and tree clone of a map from account to TWAPs: 0x4fde330, 0x52351c0, 0x561d520 |
| 0x58556c0 | 1,215 | the same row, second copy for the other market | 0x4fdcb00, 0x521d1c0, 0x561da80 |
| 0x584d630 | 1,163 | (TWAP id, TWAP state), row clone 0x56192e0 | 0x4fde780, 0x5226d90, 0x561c0e0 |
| 0x5856d40 | 1,163 | the same row, second copy for the other market | 0x4fe2180, 0x521aa10, 0x561ab20 |
| 0x583e3c0 | 1,153 | (reference oracle key, median stream tracker), row clone 0x561f860 | 0x5b45e30 (clone of the clearinghouse list), 0x565b440 |
| 0x58406f0 | 1,233 | (token, reserve), row clone 0x561c990 | 0x55ea030 (clone of the exchange state) |
| 0x5853390 | 1,203 | (template id, template), row clone 0x561bc50 | 0x55ea030 |
| 0x4508840 | 444 | walk over (token, auction token info), row clone 0x3915a40 | 0x4586fe0 |
| 0x4fe25f0 | 900 | walk over (spot pair, optional size range with its price points) | 0x5851030 |
| 0x5b54240 | 1,350 | `clone_into` for index-map buckets of (account, client order id tracker) | 0x4ed1190 |
| 0x5946460 | 406 | drop of an order book: two halves, order index, client id tracker, order list, user map | 0x58c44e0, 0x58ccbe0, 0x58d2be0 (list readers of books), 0x591e620 |

**Observed**: the bytes, the callees and the callers above, the row sizes and offsets. **Inferred**: the names. They come from the state model
of RE-010-node115-exchange-state-clones, which takes them from the field names of the MessagePack decoders. The two copies for one row
type stand for the perp and the spot market; which address belongs to which market was not decided. The spot instance is used
for the book drop because its callee 0x594b050 is registered as the drop of a spot book side; the perp instance compiles to the same body.

## Harness

`harness/src/main.rs` includes the state model of RE-010-node115-exchange-state-clones (`../RE-010-node115-exchange-state-clones/harness/src/main.rs`,
by `#[path]`) and clones a whole `Exchange` value. Nothing in the model was changed.

**Build devices.** Without fillers none of these functions is equal at any unit count from 1 to 64 that was tried in that packet. At four units
the ring clones have the node's structure except for the block after a failed allocation, which the node keeps at the end of the function.
The code depends on which library modules share a codegen unit. So this harness adds fillers behind `--cfg` names, each of which adds weight to one module:

- `v1 v2`, `b1 b2`, `q1 q2`: `Vec::push`, `Box::new_uninit` and `VecDeque::make_contiguous` for 100 (first name) and 200 (second name) sizes of plain byte rows
- `w1`, `s1`, `c1`: walks over a ring, a slice and a cloned ring for 100 sizes
- `f0`, `f1`, `f2`, `f3`: functions of 400, 1,200, 3,600 and 3,600 `black_box` statements without library code

The sets and unit counts per build are in `cases.json`. They were found by a random search over sets and unit counts (100 builds), not derived; the
node's real neighbours in these units are unknown. The model's stand-ins (the action enum, the HyperEVM state, the order history) are described in that packet.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 33 referenced symbols: 25 equal body; 3 different body; 2 not compiled by this harness; 2 import; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<exchange_ring_clone::state::exch::SeqMap<exchange_ring_clone::s` | `0x594a950` | indexmap (2.7.1) _ZN4core3ptr60drop_in_place$LT$indexmap..map..IndexMap$LT$u64$C (RE-002-node115-indexmap-drop-link) | different body: 192 bytes built, 180 in the node |
| `core::ptr::drop_in_place::<exchange_ring_clone::state::votes::SideMap<exchange_ring_clone:` | `0x594b050` | Spot book side array drop via ABCI slot 2 (RE-009-abci-spot-sides) | different body: 254 bytes built, 428 in the node |
| `<&mut core::iter::adapters::map::map_fold<&(exchange_ring_clone::state::votes::TemplateId,` | `0x561bc50` | core::ops::function::impls::<impl core::ops::function::FnMut<A> for &mut F>::cal (RE-002-node115-harness-rematch-06) | different body: 262 bytes built, 1166 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-exchange-ring-clones/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-exchange-ring-clones/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
