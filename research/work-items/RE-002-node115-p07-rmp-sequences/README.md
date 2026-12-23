# RE-002 #3929 | rmp-serde pair sequences of map fields (vendored-crates part p07)

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only: the captured program is read, never run. No gate change.

Result: the 1,733-byte rmp-serde `collect_seq` FDE at 0x223dbe0..0x223e2a5 matches a rebuild. All 1,641 literal bytes are equal
(1,654 raw-equal bytes). Of the 23 references, 17 name the same thing in the node and 3 the same function in another copy
(btree `Iter::next` 0x2387900, `do_reserve_and_handle` 0x231e050 twice). 3 are open: the two H160 user element writers 0x2297f40 and
0x22962a0, which are registered under other evidence as FDE twins, and `_Unwind_Resume` through the GOT. None differ.

| Target (end exclusive) | Bytes | Caller in #115 | Registered as |
| --- | ---: | --- | --- |
| 0x223dbe0..0x223e2a5 | 1,733 | L1Map field writer `token_name_to_canonical_deployer` 0x293c6a0 | node115-p07-rmp-seq-223dbe0 (new) |

The code is a published-crate instance (rmp-serde 1.3.0 `Serializer::collect_seq`). It carries the dependency tag vendored-crates
under the component of its caller (abci), and is not first-party credit.

## Observations (#115)

- 0x293c6a0 (registered, fp-abci) writes the key `token_name_to_canonical_deployer` and calls 0x223dbe0 once.
- 0x223dbe0 steps rows of 48 bytes, writes each as a two-element array, the key with write_str (both writer instances 0x25e8750 and
  0x25e8bf0) and the value through the H160 user element writers 0x2297f40 / 0x22962a0. That fits `L1Map<TokenName, User>`, with
  TokenName a String newtype, as in the spot deploy state of RE-001-node115-p08-book-drop (spot_evm.rs).

## Method (inferences that the build confirms)

[build.sh](build.sh) builds the committed harness of RE-002-node115-state-sequence-writers in its `state` mode (ThinLTO, 6 codegen
units of the harness crate, the `UnknownLengthCompound::from` inline hint of that packet). It adds [seq.rs](seq.rs) as module `p07`:

    pub struct CanonicalDeployers { pub token_name_to_canonical_deployer: L1Map<trackers::TokenName, User> }

It is saved through the harness's single `fu::write_value` route. `TokenName` and `User` are the harness's own types.

## Assumptions and gaps

- The struct around the field is a stand-in. Only the field's type matters for this function.
- Exception tables are not compared.
- The scan also reports 0x4498c50, 0x460c480, 0x464a630, 0x465e930, 0x5013e50 and 0x5064030 with differing references. They are not
  part of this packet.

## Replay

```sh
p=research/work-items/RE-002-node115-p07-rmp-sequences
python3 $p/census.py                                   # rechecks the stored record against the captured node
bash $p/build.sh work/p07-6 6 && python3 $p/census.py --scan work/p07-6 state 6
python3 $p/census.py --select work/p07-6.pkl
```

Dependencies are those of RE-002-node115-state-sequence-writers (vendored crates under `src/`, locked registry crates). New code is MIT.
