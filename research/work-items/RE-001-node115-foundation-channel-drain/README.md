# RE-001 #3906 | What does the 0x5a8d420 channel finalizer destroy?

Foundation, Linux x86-64 node #115, ELF virtual addresses in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 28db14324b. One shared Rust drop-glue window.
No first-party credit or gate change.

## Observations

The [existing Arc comparison](../RE-008-node115-consensus-identity-batch-29/)
treated the payload cleanup as an opaque call. At 0x5a8d42e the instruction
`e8 3d 54 fb ff` passes the allocation plus 0x80 to 0x5a42870.
The complete .text FDE [0x5a42870, 0x5a42a17) is 423 bytes.
Its CFI after the LSDA pointer and its LSDA through the type table base
match the compiled function. See [offline.log](offline.log) for both strings.

* 0x5a428ad calls 0x58189f0 with the result on the stack and arguments
  at +0x120 and +0. A signed comparison against 0x8000000000000002
  exits the drain for the two lowest signed words.
* For a value, the loop at 0x5a428fd traverses 40-byte entries. Each
  pointer at entry +32 loses one strong reference. A transition to zero
  calls the finalizer via 0x64e4fd0, which resolves to 0x5a8d060.
  Empty entries skip iteration. Zero capacity skips deallocation.
* At 0x5a42943 the list starts at +0x128. Each block links at +0xb08
  and frees 0xb20 bytes, consistent with 32 slots of 88 bytes plus 32.
  A non-null waker at +0x80 dispatches through vtable +0x18. The cleanup
  paths also release remaining entries, storage and the waker.

## Build and replay

From the repository root on Linux x86-64 with Rust and Cargo 1.95.0,
GNU binutils, Bash, Python 3, pyelftools 0.33 and Capstone 5.0.7.
Only the first command needs a populated cache or locked dependency fetch.

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes/Cargo.toml
d=research/work-items/RE-001-node115-foundation-channel-drain
python3 "$d/replay.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5a42870 --stop-address=0x5a42a17 artifacts/node/115/hl-node
```

[build.sh](build.sh) obtains parking_lot, pin-project-lite and
tikv-jemallocator from the locked RE-008 sender probe. It hashes and copies
the vendored Tokio 1.53.1 source into work/. Two pointer accessors there
retain otherwise private generic functions. The only change inside an
existing function definition is an inline attribute on Chan::drop.
[main.rs](main.rs) requests drop_in_place for the unbounded channel and
Rx::pop with the [message layout](up.rs). The probe uses ThinLTO,
overflow checks, optimization level 3, eight final codegen units, an
inline threshold of 300 and retained linker relocations. No capture or
probe executes. Registration uses `python3 "$d/replay.py" --register`
and `make catalogue`.

## Results and limits

Two builds with the inline hint give identical [linked code](body.bin).
One relocation-qualified match, zero raw-equal, zero unmatched in the
selected comparison. 402/423 bytes agree raw and 395/395 agree outside
seven four-byte GOTPCREL and PLT32 fields with addend −4. The
[records](windows.json) give all operands and destinations.
[Replay](replay.py) rejects short and extended bodies and a low-bit flip
at each position, including every displacement. The stronger inline(always)
hint gives the same length but differs outside relocations at offsets 72
and 83. It uses JLE with the preceding integer instead of JL. Neither
byte is masked. The flags and hint are experimental.

The same build reproduces the already counted 528-byte queue pop at
0x58189f0, 519 raw and 516/516 outside three fields. Its panic Location
matches the list.rs suffix and 416:45 but the path lengths differ.
The 40-byte row's Arc finalizer reaches a vector with 360-byte elements
and cleanup at +16. An indirect callback models an opaque, potentially
unwinding payload drop. This yields 254 bytes versus 240 at 0x5a8d060.
No additional windows for these controls. Original message and payload
types, dynamic waker, allocator identity, personality, full unwind
placement and whole-component identity remain open. Next resolve the
tagged cleanup at 0x5b1d0f0 called by 0x5a8d060.
