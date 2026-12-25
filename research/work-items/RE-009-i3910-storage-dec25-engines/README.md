# RE-009 #3910 / #3927: construction of the fast and the slow ABCI engine (1 FDE, 2,364 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run.
- `0x5a6bfb0` equals compiled Rust outside the relocation fields, over its complete `.eh_frame` FDE.
  `tools/unwind_compare_115.py` gives `equal`. Tag: node-runtime, first-party (Locations `node/src/node.rs:608:9` and `:623:40`).

## Observed

Arguments: a boxed state (0x42c8 bytes), a 0xb70-byte value, a flag. Result: two `Arc`s.

1. `0x16928b0` and `0x57c42d0` give a value that goes with a reference to the state to `0x55ea030`. The result, 0x42c8 bytes, is boxed. The
   given state itself is kept.
2. `0x548ce30` takes that box and the 0xb70-byte value and returns a box of 0x4e38 bytes.
3. The fast engine (0x470 bytes) holds this box, an `Arc<AtomicU64>` that starts with the word at `+0x28` of the box, a 0x450-byte part that
   `0x38c6590` makes from an empty option, the time 1970-01-01 00:00:00 and two false bytes. `0x5a08720` is called on it; the two optional
   strings that it returns are dropped.
4. The engine goes into a lock named `fast_abci_engine` (`0x567bd50`), then through `with_tracking` (`0x567bc40`) and
   `without_write_sampling` (`0x567bb70`), then into an `Arc`.
5. The lock is entered under the name `fast_height` (`0x4f1b280`, Location line 623). The result is an `Arc<AtomicU64>`.
6. The input of the slow engine (0x438 bytes) holds the given state. It first gets a counter of its own from the word at `+0x28` of the state.
   That counter is dropped at once and replaced by the one from step 5, so both engines share one counter.
7. The input then gets a 0x420-byte record: two empty options, a latency observer `vote_abci_digest` (limit 2.5, first field set to
   0.25), the daily writers `abci_digest_quorum` and `abci_hashes` in hourly mode, and two empty collections.
8. The flag is stored at `+0x431` of the input. `0x5a08f80` makes the slow engine, `0x5649680` puts it behind its own lock with the name
   `node_slow_abci_engine`, and the result goes into the second `Arc`.

So the fast engine starts from a copy of the state with other stores, and the slow engine owns the given state.

## What the bytes required

| Source form | Effect |
| --- | --- |
| Lock builders `fn f(mut self) -> Self { self.raw = self.raw.f(); self }` | two copies of 0xb28 bytes per builder call. Without the assignment there is one or none |
| The fast engine as an expression inside the call of the lock constructor | its stack slot is shared. In a `let` of its own it lives for the whole function |
| `Slow::new(state).tracked(height)`, with one method by value that sets the counter and the record | the counter is alive while `Slow::new` runs, which gives the two separate landing pads for the state. The input is dropped in the same function as the writers; with `&mut self` the code is equal but the exception table is not |
| The record as a block inside `Some(..)`, its two empty options taken from a tuple | the observer is written straight into the input and the other parts go through one more copy |
| `Engine::fast` calls an inner constructor with the counter and `None` | separate clean-up of the boxed state, and the empty option is stored before the counter |
| The drop code of `Arc<AtomicU64>` belongs to the crate of `engines`, not to the crate of the callees | the call of its `drop_slow` cannot unwind |

## Inferred, not established

- All names of types and methods, and that the collections of the record hold votes. Names in quotes are strings of the binary.
- The meaning of the flag. It is called `recording` here without evidence for that word.
- That the 1970 value is a time that has not been set yet, and that the word at `+0x28` of both states is the height. The second follows
  from the name `fast_height` and from the earlier work on the gossip bootstrap.
- The types have the sizes, offsets and drop shapes that this function shows. The contents of the states are not modelled.
- Callees are stand-ins and not compared here. `verify.py` checks the addresses of known callees, that calls go to function starts, that
  referents and destinations correspond one to one, and the texts and source locations.

## Checks

`offline.log` is the output of `python3 verify.py --rebuild --self-test`: two offline builds, each with an empty `CARGO_HOME`, then the
comparison, then one-bit and structural corruptions, which must all be rejected. The test is
`tests/test_storage_i3910_dec25_engines_115.py`. The source is MIT and independently written.
