# RE-010 #3914: byte identity of five vote-set helpers of the node #115 raw signature tracker

Component `l1-shared` (issue #3914, gate `identity`). Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The binary is never executed.

## Result

`probe/`, built by `cargo +1.95.0 build --offline --locked --release` (opt-level 3, ThinLTO, overflow checks, default
codegen units, no registry dependencies), contains a function equal to each complete FDE below in every non-relocation
byte: 2,148 of 2,148, with 188 bytes masked in 47 four-byte fields. Two builds are identical.

| FDE | Bytes | Function (names are ours) | Fields |
| --- | ---: | --- | ---: |
| `0x36874e0..0x3687704` | 548 | `Votes::quorum`: collect signer keys, compare weights | 8 |
| `0x36d23c0..0x36d252a` | 362 | drop glue of `Votes` (two address maps) | 7 |
| `0x3927b60..0x3927d08` | 424 | `BTreeMap<Address, Time>` clone, `clone_subtree` | 15 |
| `0x4587370..0x45875b1` | 577 | `VecDeque<(Address, Time)>::clone` | 8 |
| `0x451db50..0x451dcf9` | 425 | `BTreeSet<Address>::from_iter` over the vote keys | 9 |

`verify.py` checks every field against its exact target address, and checks that the probe field reaches the matching
symbol, import or source `Location`.

`0x36d23c0` is already registered on main by `node115-l1pair-variant-36d23c0`, so this packet registers only the
other four windows (1,974 B). Its rebuild stays here as a second, independent match.

## Observations

- `0x36874e0` is called only from `0x368fa30`, twice. `0x4587370` is called only from `0x368fa30`, and `0x3927b60` only
  from `0x368fa30` and itself. `0x451db50` is called only from `0x36874e0`. `0x36d23c0` has nine direct call sites.
- `0x36874e0` builds an ordered set of 20-byte keys from the map of votes and passes it to the weight comparison
  `0x3bcad50`. It then walks the second map and drops both sets.
- `0x451db50` sorts through the GOT slot `0x64e9420`, which holds `0x36fe7d0` (`driftsort_main`).

## Inferences (needed for byte equality)

- The second signer kind is uninhabited in this instantiation, so its set is always empty and its weight test is true.
- `driftsort_main` for the address key is instantiated in an upstream crate. Without that the sort call is direct.
- `L1Map::iter` is `#[inline]`.

## Limits

- The calling function `0x368fa30` (2,894 B) is not reproduced. The probe's `Tracker::add` follows its control flow
  only to supply types and callers, and no identity is claimed for it.
- Of the direct callees outside this packet, `0x37cd3f0`, `0x36cdd20`, `0x34affe0` and `0x3dd4ec0` are not registered.
  For `0x37cd3f0` the probe's copy is known to have a different size (178 B against 316 B). Only the call boundaries
  are compared here.
- The allocator, panic and raw-vec error slots are pinned by address; the target has no symbols to confirm their names.

## Reproduce

```
python3 research/work-items/RE-010-node115-signature-votes-identity/verify.py
```

`--write` regenerates `records.json` and `body.bin`; without it the run fails on drift. `offline.log` holds one
verifier run and one run of the probe's own behavior assertions (the probe is our code, not the target).
