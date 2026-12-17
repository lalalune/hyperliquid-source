# RE-012 · Shared greeting encoder · Issue #3911

Component transport. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `931325e41`. All addresses are linked ELF VAs. What source and code
generation give the complete 901-byte encoder at 0x2700cc0, and can every
operand be predicted without reading it?

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) has both rebuild comparisons, the corruption controls and the net-utils tests in three configurations.
- Proof of change: The [previous candidate](../RE-012-node115-greeting-write/records.json) measured 689 bytes. The [new object](rebuilt.hex) covers the whole FDE 0x2700cc0..0x2701045. [After placement](placed.hex) 901 of 901 bytes are equal with no mask. Before placement 706 are.
- Runtime logs: [Static checks](offline.log) and [operands](records.json). No captured code executed.

### Observations

0x2700cd0 saves the incoming reference. 0x2700d6b and 0x2700f13 pass that
same value to the two-pass encoder 0x232b860, on the direct path and inside
the Tokio blocking region. The [rejection wrapper](../RE-012-node115-transport-rejection-encode/README.md)
passes the address of a stack slot to an outlined dispatcher instead.

The earlier candidate added one reference level here and left the blocking
region in a separate function. Passing `value` directly removes the level.
Tokio's entry, context restore and reset code are inlined at this site when
the dependencies use 64 codegen units and the driver 12. With 16 dependency
units the body is 838 bytes. Other counts tried gave 354 to 1032.

The last difference was the order of two stack objects. LLVM sorts them by
uses per byte before it merges tails. The Result had 16 uses in 32 bytes and
its neighbour 13 in 24, so the neighbour came first. The target has the
opposite order. A mode test in the success arm duplicates the copy of the
vector, raises the count and gives the target order. The final
instructions are otherwise the same.

### Reconstruction and limits

The [writer](../../../src/net-utils/src/tcp/write.rs) selects the two code
shapes with a constant parameter. It has no effect on behavior. It stands in
for a codegen-unit boundary in the original build that this driver does not
reproduce. The debug assertions in the two match arms are inferred from code
generation only. The original may test something else there.

One build gives this body and the registered 383-byte rejection body with
the same relocation fields. `rebuild.py` in the rejection packet describes
its own earlier source, where both wrappers had equal code. Use the command
below for the current source.

### Placement

* 39 operands come from instructions in the greeting decoder 0x2700010,
  which is another FDE with the same clock, blocking and argument cache
  operations. [The table](rebuild.py) pairs each site and requires the same
  kind of instruction.
* The scheduler check is one of 14 clones of the decoder's 0x2451fc0.
  Outside the compared range 13 have exactly one direct caller. The
  remaining one is 0x24531c0.
* The sizing pass is the only FDE equal to the registered 329-byte body.
* One .rodata table maps the eight error tags to the compiler's offsets.
* Two error destructor pairs fit. The nearer one is used. This proximity
  rule is a hypothesis, tested by the final comparison. The other pair fails.
* The deallocator is the GOT slot that relocates to 0x635de30.

Four thread-local loads use R_X86_64_GOTTPOFF. The linker rewrites each to
an immediate move, as the x86-64 TLS ABI allows. Placement applies that
rewrite and takes the offset from the decoder.

The test forbids reads inside the compared range during prediction. It
changes every operand, tries each other scheduler clone and the other
destructor pair, and flips a bit in every compiler byte. The callees and
exception metadata are not covered. The inlined sizing pass in this build is
332 bytes against 329, so its earlier registration stays as it is. No
component gate changes.

## Reproduce

Cached locked dependencies, Rust 1.95.0 (59807616e 2026-04-14), edition 2021
driver, opt-level 3, ThinLTO, checked overflow, tikv-jemallocator 0.6.0 and
Tokio 1.53.1. From the repository root run

```sh
P=research/work-items/RE-012-node115-transport-shared-encode
for d in a b; do
  export CARGO_TARGET_DIR="$PWD/work/shared-encode-$d"
  RUSTFLAGS=-Csave-temps cargo +1.95.0 build --offline --locked --release --manifest-path "$P/Cargo.toml"
  python3 -B "$P/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
done
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --all-features
python3 -B -m unittest -v tests.test_transport_shared_encode_115
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Next, the decoder at 0x2700010 inlines the same blocking region and is
still 563 bytes against 1,473.
