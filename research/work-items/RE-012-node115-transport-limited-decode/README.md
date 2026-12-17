# RE-012 · Limited greeting decode · Issue #3911

Component transport. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `6a7fa4ae8`. All addresses are linked ELF VAs. What source and code
generation give the complete 1,473-byte wrapper at 0x2700010, and can every
operand be predicted without reading it?

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) has both rebuild comparisons, the five behavior tests and the corruption controls.
- Proof of change: The [previous candidate](../RE-012-node115-async-greeting/records.json) measured 563 bytes. The [new object](rebuilt.hex) covers the whole FDE 0x2700010..0x27005d1. [After placement](placed.hex) 1,473 of 1,473 bytes are equal with no mask. Before placement 1,281 are.
- Runtime logs: [Static checks](offline.log) and [operands](records.json). No captured code executed.

### Observations

The wrapper calls the greeting decoder 0x2ce1590 at 0x27000fc, 0x2700195 and
0x27003df. These are the direct path, a blocking request that needs no
handoff and one that enters Tokio's blocking region. The first two share no
code, although they do the same work.

The panic locations at 0x2700562 and 0x270057b are
z_forks/bincode-fork/src/lib.rs:171:22. They feed the subtraction overflow
panic, so the consumed byte count is an ordinary checked `-`. The target
computes that count on every path and then discards it.

### Reconstruction

Four source facts close the gap from 563 bytes.

* The codec subtraction is inlined three times, with two shared panic sites.
* The closure returns the decoded Result and an `Option<usize>` count. The
  target stores both parts before it reads the second clock.
* One more closure sits between the wrapper and `block_in_place`. Without it
  the direct and no-handoff calls merge.
* Tokio's entry, restore and reset code inlines here with 64 dependency
  codegen units and 6 for the driver. Four driver units give the same size.

The [source](src/main.rs) holds the wrapper. The decoder comes unchanged from
[net-utils](../../../src/net-utils/src/gossip/greeting/decode.rs) and the
slice reader from the [greeting packet](../RE-012-node115-transport-greeting-decode/README.md).

### Limits

* `#[inline(never)]` on `decode_value` stands in for a codegen-unit boundary.
  In this driver it is a jump to the decoder. The target calls the decoder.
* The unit counts, the extra closure and the count's `Option` are inferred
  from code generation. Other source could give the same code.
* The driver is a comparison crate. The
  [net-utils wrapper](../../../src/net-utils/src/tcp/typed.rs) is unchanged
  and does not produce this body.
* Our fork writes the subtraction as `checked_sub` and `expect`. The target
  does not. That crate belongs to another component and is unchanged.

### Placement

* 42 operands come from the next wrapper, 0x27005e0, which decodes another
  message type. [The table](rebuild.py) pairs each site and requires the same
  kind of instruction. The encoder 0x2700cc0 is not used, because its own
  packet takes operands from this function.
* The scheduler check is one of 14 clones. Outside the compared range 13 have
  exactly one direct caller. The remaining one is 0x2451fc0.
* The decoder is the only FDE equal to its registered 414-byte body.
* The Result destructor has a 51-byte shape with two clones. 0x57d7770 has
  its own caller, which leaves 0x26a8c60. The search pattern is written from
  the target's destructor. Ours inlines the io::Error destructor and is
  larger, so this callee is not reproduced.

Four thread-local loads use R_X86_64_GOTTPOFF. The linker rewrites each to
an immediate move, as the x86-64 TLS ABI allows. Placement applies that
rewrite and takes the offset from the sibling.

The test forbids reads inside the compared range during prediction. It
changes every operand, tries each other scheduler clone and the other
destructor, and flips a bit in every compiler byte. The callees, data
objects and exception metadata are not covered. No component gate changes.

## Reproduce

Cached locked dependencies, Rust 1.95.0 (59807616e 2026-04-14), edition 2021
driver, opt-level 3, ThinLTO, checked overflow, tikv-jemallocator 0.6.0 and
Tokio 1.53.1. From the repository root run

```sh
P=research/work-items/RE-012-node115-transport-limited-decode
for d in a b; do
  export CARGO_TARGET_DIR="$PWD/work/limited-decode-$d"
  RUSTFLAGS=-Csave-temps cargo +1.95.0 build --offline --locked --release --manifest-path "$P/Cargo.toml"
  python3 -B "$P/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
done
cargo +1.95.0 test --offline --locked --manifest-path "$P/Cargo.toml"
python3 -B -m unittest -v tests.test_transport_limited_decode_115
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Next, the wrappers 0x26fe940, 0x26ff210, 0x26ff830 and 0x27005e0 share this
template for other message types and are unregistered.
