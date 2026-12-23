# Derived Clone of the Action enum (#3912)

Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static
analysis only; the captured node was never executed.

### Result

`0x5b3ea20..0x5b3fd42` (4,898 B; allocated by address to the rust-alloc part 5 list, but the code is the first-party derived Clone of
the Action enum, so it is registered under action-wire) is `<Action as Clone>::clone`: one jump table over the
92 variants (niche tags 0x86.., dataful variant at index 20), each arm cloning its payload and writing the tag. The
harness here compiles it to a body of the same length whose bytes equal #115 outside the relocation fields: 4,730 B
raw-equal, 55 relocation fields masked (34 calls, 12 GOT function and 8 GOT data loads, 1 jump table). The jump table
operand is checked.

`0x5b50b60..0x5b50c1c` (188 B, on the consensus part lists by address) is `<CancelAction as Clone>::clone`: the cancel
list is copied with one allocation and one `memcpy` (the `Copy` specialisation of the slice clone), then the flag byte.
It matches once `Cancel`, and the `Asset` and `Oid` newtypes it holds, are `Copy` (`harness/.../types.rs`).
Inference: those types are `Copy` in #115; the earlier harness cloned the list element by element.

2 windows, 5,086 B, 4,906 B raw-equal, both first party, component action-wire (`CancelAction` is an action
payload). Both extents were unregistered.

Follow-up 2026-12-19: three more windows, all first party (action-wire), all previously unregistered.

- `0x5b5a120..0x5b5b358` (4,664 B, on the consensus part list by address) is `<VoteGlobalAction as Clone>::clone`,
  the callee of the dataful arm of `Action::clone` (call at 0x5b3f4e1). One jump table over the 114 variants
  (tags 0x14..0x85, dataful variant at index 77); 4,462 B raw-equal, 67 relocation fields masked (33 calls, 26 GOT
  function and 6 GOT data loads, 1 jump table, 1 data operand), all operands checked.
- `0x5b6ced0..0x5b6cffd` (301 B) is `<UnvalidatedVec<Index> as Clone>::clone` with the slice copy inlined (element
  by element, 8-byte elements); `VoteGlobalAction::clone` calls it with pointer and length. 292 B raw-equal.
- `0x5b6d000..0x5b6d0a2` (162 B) is `<UnvalidatedVec<User> as Clone>::clone` (the `Copy` path: one `memcpy` of the
  20-byte elements), called twice from the `L` arm. 150 B raw-equal.

5 windows, 10,213 B, 9,810 B raw-equal at that point. After the `SpotDeployAction` follow-up below landed first on
main, both were rebuilt together: packet total 8 windows, 15,997 B, 15,121 B raw-equal, 6 stored bodies (offline.log,
last section).

How the arms were read (observation): rustc folds an arm into the copy of the whole value, with no constant tag
store, when the payload is a plain primitive (`bool`, `u64`, `NonZeroU64`, `u8`) or plain `Copy` fields; a newtype
or enum payload keeps its own arm. #115 has its own arm for ten 8-byte variants (`b_ e_ m_ o_ q_ g x bb_ cc_ ooo_`),
for `jj_` and for `q` (`Option`), and folds `aa_` and `hh_`. The harness changes in `vote_global.rs`:
those twelve payloads are newtypes that are `Clone` but not `Copy` (`ClonedU64`, `ClonedNonZeroU64`, `ClonedU8`);
`aa_` is `(Ipv4Addr, bool)` and `hh_.a` is `[u8; 20]`; `n` has two `Option<u32>` fields (#115 copies them as one
16-byte block); `x_` is `UnvalidatedVec<Index>` (#115 calls the slice copy directly, as for `UnvalidatedVec`;
a plain `Vec` kept `Vec::clone` out of line); `User` is `Copy` (memcpy path). Inference only: these are codegen
stand-ins that reproduce the clone code; the real #115 type names of those payloads are unknown, and the
`hh_` and `aa_` stand-ins do not keep the serialized form of an address or node IP. `Action::clone` and
`CancelAction::clone` are unchanged by these edits (same stored bodies).

### What changed against the earlier harness

`harness/` is the harness of [RE-010-i3912-action-traits-clone-debug](../RE-010-i3912-action-traits-clone-debug/README.md)
with two changes. That harness compiled `Action::clone` to 4,885 B; the only difference was the `EvmRawTx` arm
(index 8). There #115 loads four words of the payload and calls the first through a pointer
(`call qword ptr [r8]`, r8 = word 0, arguments word 3 by address, words 1 and 2): the inlined
`bytes::Bytes::clone`, which calls `vtable.clone(&data, ptr, len)`. The earlier harness had a `Vec<u8>` stand-in
with an out-of-line clone. `EvmBytes` is now a newtype of `bytes::Bytes` 1.11.1 (the version in
RE-002-node115-data-objects/versions.tsv), vendored from `src/node115-l1-block-number-precompile/vendor`. rustc puts
the vtable reference (the niche field) first, which gives the word order #115 uses.
Second change (follow-up, same day): `Cancel`, `Asset` and `Oid` are `Copy`; `Action::clone` is unchanged by it.
Inference: alloy-primitives `Bytes`, a newtype of `bytes::Bytes`, is the real type of `EvmRawTxAction.data`.

### Follow-up 2026-12-19: `SpotDeployAction::clone` (3 copies)

`0x5b59990`, `0x52037d0` and `0x3d20900` (1,928 B each; on the rust-core part 6 list by address) are
`<SpotDeployAction as Clone>::clone`, the callee of the `SpotDeploy` arm of `Action::clone` (`0x5b3ee1e` calls
`0x5b59990`; `0x52037d0` and `0x3d20900` are called from two other, unregistered `Action::clone` instances at
`0x51f5970` and `0x3d17fc0`). Same 16-entry jump table as the harness. Two source changes give the #115 body:

- `main.rs` no longer instantiates `traits::<UnvalidatedAnnotation>()`. With those extra users rustc keeps
  `UnvalidatedAnnotation::clone` out of line (1,508 B body, one call in arm 8); #115 inlines it into arm 8. This is a
  build device: the binary does not show whether #115 has other users of that clone.
- `User` (vote_global.rs) is `Copy`. #115 clones the 21-byte `(User, bool)` rows of `UserGenesis.blacklist_users`
  with one allocation and one `memcpy` (the `Copy` specialisation); with `User: Clone` only, the build copies row by
  row (1,954 B). Inference: `User` is `Copy` in #115.

The three windows are one compiled body; `clones.py` resolves the operands of each copy against its own callees
(5 calls, 22 GOT function and 13 GOT data loads, 1 jump table, 2 data references), and all pass. They are first party,
component action-wire (`plan.json` first_party += `SpotDeployAction`). The two earlier windows reproduce unchanged
with the new source. Packet total: 5 windows, 10,870 B, 10,217 B raw-equal; the 3 new windows are 5,784 B
(1,793 + 1,759 + 1,759 B raw-equal). The two calling `Action::clone` instances stay unregistered.

### Checks

`clones.py` (after RE-005-i3912-indexmap-clones/clones.py) finds post-ThinLTO functions of equal length whose bytes
equal the target outside relocation fields, then requires every string, jump table and data operand to agree
(RE-008-alt-state-decoders/census.py). A scan of all unregistered matches of each build found only these functions.
Two clean builds, at the checkout path and through the symlink `/tmp/node115-re005-i3912-action-clone`, give the
same body (offline.log).

### Not matched

`0x5b58140` (6,219 B), `Hip3DeployAction::clone`, the callee of arm 68 (`Hip3Deploy`). The harness body is 4,561 B
with a smaller frame (0x118 against 0x218). #115 calls five different BTreeMap clones, three different VecDeque
clones and more Vec clones, so the #115 payload types of that enum differ from the harness (its jump table has 25
entries, 23 distinct arms). A scratch build (not committed) reaches 6,209 B with these changes: the
seven per-coin list variants as `UnvalidatedMap<PerpCoin, _>` (#115 calls a BTreeMap clone in each arm, an `L1Map`),
no separate instantiation of the `Hip3StarProxyOperation` and `Hip3StarOperation` clones (#115 inlines them), and
`CancelAll.assets` as an `Option` (#115 tests the capacity niche before copying). The one difference left is the
clone loop of the 22-byte `SetSubDeployerInput` elements: #115 copies 2 bytes and then 20, the build copies 22 as one
block. Field order and `Copy` on its field types did not change that. Not registered.

### Replay

```sh
P=research/work-items/RE-005-i3912-action-clone
export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=$PWD/work/target-aclone RUSTFLAGS="-C save-temps"
(cd $P/harness && cargo +1.95.0 build --release --offline --locked)
python3 $P/clones.py --verify --rebuild $CARGO_TARGET_DIR/release/deps --build cgu16
python3 -m unittest tests.test_action_clone_115
```

Build: rustc 1.95.0, opt-level 3, overflow checks, ThinLTO, 16 codegen units (the harness profile; `cgu16` is the
build name), legacy symbol mangling. `offline.log` holds the commands and outputs. No gate changes.
