# RE-001 · Three more L1Map MessagePack row readers, with the row-buffer helper (#3906)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component `foundation` (`base/src/l1_map`). Comparator: `census.py` of RE-008-alt-state-decoders.

## Context

The `L1Map` row readers of the second crate copy (0x5966000-0x59cd000) store the clamped length hint as the
capacity of an empty row buffer, where the RE-008 type library stores the constant 0. This packet found that a
generic helper in a module of its own, `row_buffer::with_hint::<(K, V)>(hint)`, reproduces the register form.
RE-005-i3912-l1map-rmp-visitors and -2 found the same cause independently and registered 205 of these readers
first, so this packet credits only what was still unregistered on main when it was rerun (see `offline.log`).

## Observations

* Three readers stayed unmatched because their key or value newtype is missing from the library. The name passed
  to `deserialize_newtype_struct` gives it away: its length is loaded into `ecx` and its text is the next
  `lea` operand. 0x59804d0 passes `ColdHardVoter` (13) where the library had `CValidator` (10);
  0x5981b70 passes `User` (4) for the key of a map to `Signature`; 0x597cec0 passes `Unvalidated` (11) for
  the value of a map keyed by `User`. Everything else in the three bodies already matched.
* Adding `L1Map<ColdHardVoter, ()>`, `L1Map<User, Signature>` and `L1Map<User, Unvalidated<u64>>` to the
  library (`exercise_rows_b`) matches the three readers and 9 `rmp_serde` `any_inner` pair readers.
* Control: the unchanged RE-008-alt-spot-evm-outcome harness, rebuilt the same way, reproduces 0 of the 12
  windows (`control.py`, end of `offline.log`). The `diff` at the end of the log lists the source changes:
  the helper and the three instantiations.

<!-- table -->
| Attribution | Windows | Bytes | Raw-equal bytes |
|---|---:|---:|---:|
| foundation | 3 | 2,835 | 2,705 |
| vendored-crates | 9 | 25,494 | 24,344 |
| Total | 12 | 28,329 | 27,049 |
<!-- /table -->

All windows are equal outside relocation fields; relocation fields stay masked and were checked by kind
(function starts, GOT slots, constants, jump tables) as `census.py` does. Foundation credit follows the census
rule: an `L1Map<` method of the harness crate whose constants include the map own `duplicate key` text.

## Inference and limits

* `ColdHardVoter` is the target serde name; that it wraps a 20-byte address is inferred from the equal body.
  `Unvalidated<u64>` stands for an 8-byte payload whose own type is not established.
* Key and value types elsewhere are layout stand-ins; labels say so and give the number of addresses that share
  a body.
* The vendored `any_inner` windows go to the `vendored-crates` dependency, not to first-party credit.
* About 75 readers of the same block remain unmatched; the lane-3912 worker is adding their types.
* No gate changes.

## Replay from the repository root

```sh
p=research/work-items/RE-001-node115-l1map-hinted-rows
export CARGO_TARGET_DIR=$PWD/work/target-l1map-hinted RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
(cd $p/harness && cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet $p --verify --rebuild $CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps
python3 $p/control.py $CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps
python3 -B -m unittest -v tests/test_alt_state_decoders_115.py
```

The cargo build ends in a failed final link (the inherited driver declares the jemalloc symbols without linking
jemalloc); the compared post-ThinLTO objects are written before it. Needs a Linux x86-64 host. No captured
program is executed.
