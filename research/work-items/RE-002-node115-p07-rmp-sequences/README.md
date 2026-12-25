# RE-002 #3929 | rmp-serde pair sequences of map fields (vendored-crates part p07)

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only: the captured program is read, never run. No gate change.

Result: two rmp-serde `collect_seq` FDEs, 2,997 bytes, match one rebuild (12 codegen units): all literal bytes are equal
(2,847 raw-equal bytes in all), and no reference differs.

0x223dbe0..0x223e2a5 (1,733 bytes, 1,654 raw-equal): Of the 23 references, 17 name the same thing in the node and 3 the same function in another copy
(btree `Iter::next` 0x2387900, `do_reserve_and_handle` 0x231e050 twice). 3 are open: the two H160 user element writers 0x2297f40 and
0x22962a0, which are registered under other evidence as FDE twins, and `_Unwind_Resume` through the GOT. None differ.

| Target (end exclusive) | Bytes | Caller in #115 | Registered as |
| --- | ---: | --- | --- |
| 0x223dbe0..0x223e2a5 | 1,733 | L1Map field writer `token_name_to_canonical_deployer` 0x293c6a0 | node115-p07-rmp-seq-223dbe0 (already registered by this packet) |
| 0x22055b0..0x2205aa0 | 1,264 | `ValueState::serialize` 0x289f910, field `hvs` | node115-p07-rmp-seq-22055b0 (new) |

0x22055b0 (1,264 bytes, 1,193 raw-equal): of its 20 references, 13 name the same thing, 5 the same function in another copy
(`write_array_len` three times, btree `Iter::next`, `write_str`), and 2 are open (`_Unwind_Resume`).

Both are published-crate instances (rmp-serde 1.3.0 `Serializer::collect_seq`). They carry the dependency tag vendored-crates
under the component of their caller (abci; l1-shared for 0x22055b0), and are not first-party credit.

## Observations (#115)

- 0x293c6a0 (registered, fp-abci) writes the key `token_name_to_canonical_deployer` and calls 0x223dbe0 once.
- 0x223dbe0 steps rows of 48 bytes, writes each as a two-element array, the key with write_str (both writer instances 0x25e8750 and
  0x25e8bf0) and the value through the H160 user element writers 0x2297f40 / 0x22962a0. That fits `L1Map<TokenName, User>`, with
  TokenName a String newtype, as in the spot deploy state of RE-001-node115-p08-book-drop (spot_evm.rs).

- 0x22055b0 is called once, from 0x289f910 (registered, `ValueState<B32,B20,()>::serialize`, direct writer), whose other field
  writer is 0x22107b0 (registered). 0x289f910 is called from 0x225ed90 (registered), the sequence of (action, ValueState) pairs
  whose key writer is 0x28e7450 (VoteGlobalAction), called from 0x28a4d20 (`UniqueKeyState<VoteGlobalAction,B32,B20,()>`).
- 0x22055b0 steps a btree map (`Iter::next` 0x2387b20). Each element is a two-element array: the key text is made by
  impl-serde `to_hex_raw` (0x2eabb50, called through the GOT) and written with `write_str` 0x25e8750; the value is written by
  the Tuple element writer 0x2298ac0, which emits nil (0xc0), so the value type is `()`. In the buffered branch the whole pair goes
  to 0x22919d0 (registered by RE-001-node115-rmp-user-unit-tuple-p08).

## Method (inferences that the build confirms)

[build.sh](build.sh) builds the committed harness of RE-002-node115-state-sequence-writers in its `state` mode (ThinLTO, 12 codegen
units of the harness crate, the `UnknownLengthCompound::from` inline hint of that packet). It adds [seq.rs](seq.rs) as module `p07`:

    pub struct CanonicalDeployers { pub token_name_to_canonical_deployer: L1Map<trackers::TokenName, User> }

It is saved through the harness's single `fu::write_value` route. `TokenName` and `User` are the harness's own types.

For 0x22055b0, seq.rs adds `UniqueKeyState<GlobalKey, Validator, B20, ()>`, and build.sh adds the vendored impl-serde 0.4.0
(`src/node115-risk-outcome-rmp/vendor`) as a dependency of the harness crate. Three details were needed, each tried in a build
(raw outputs in [offline.log](offline.log) for the final build only):
- `B20` is a serde newtype over a 20-byte hash `H20` whose text comes from `impl_serde::serialize::serialize_raw`. With the hash
  type itself as key, rmp-serde's byte-array probe runs the hex encoder once more and the writer is 1,309 bytes; with the
  harness's own `hex` module the call is direct, not through the GOT.
- The key type has no other users, so its element is inlined in the direct branch.
- The ValueState must also be written in the buffered branch of the outer sequence (`UniqueKeyState`), so that the pair writer
  is a separate function with callers there.

## Assumptions and gaps

- The struct around the field is a stand-in. Only the field's type matters for this function.
- `GlobalKey` wraps the harness's `votes::VoteGlobalAction` with a constant order only so that it can key a map; the node's order
  is not observed. `Validator` for the `vks` key and the names `H20`, `B20`, `GlobalKey` are ours; only the `hvs` writer is
  claimed here.
- The scratch builds that led to the three details above (1,391, 1,916, 1,308 and 1,309 bytes) are described, not logged.
- Exception tables are not compared.
- The scan also reports 0x4498c50, 0x460c480, 0x464a630, 0x465e930, 0x5013e50 and 0x5064030 with differing references. They are not
  part of this packet.

## Replay

```sh
p=research/work-items/RE-002-node115-p07-rmp-sequences
python3 $p/census.py                                   # rechecks the stored record against the captured node
bash $p/build.sh work/p07-12 12 && python3 $p/census.py --scan work/p07-12 state 12
python3 $p/census.py --select work/p07-12.pkl
```

Dependencies are those of RE-002-node115-state-sequence-writers (vendored crates under `src/`, locked registry crates), plus impl-serde 0.4.0 from `src/`. New code is MIT.
