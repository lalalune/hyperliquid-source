# RE-012 #3927 | How is the slow ABCI engine constructed?

Component node-runtime, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b226f7b60a. Static ELF virtual addresses with exclusive ends.
[Inventory](../RE-012-node115-node-runtime-function-inventory/inventory.tsv)
set C, private callee of 0x5a6bfb0. One constructor window. No gate change.

## Observations

In [0x5a6bfb0,0x5a6c8ec), R13 loads the memcpy slot at 0x5a6c07c.
At 0x5a6c5c3 the caller copies 0x438 bytes to stack +0x5508 and, if
BPL is nonzero, sets byte +0x5939 (input +0x431) to one. The call at
0x5a6c5f8 takes the destination +0x1240 in RDI and that input in RSI.
The next call through 0x64ebc98 to 0x5649680 pairs the output with
the 21 bytes `node_slow_abci_engine` at 0x93afc4.

The constructor [0x5a08f80,0x5a090c2) saves four fields and passes
the original RSI to 0x38c6590. This helper [0x38c6590,0x38c66ec)
tests the input dword against 2. At 0x38c6612 it tests the staged
tag, selecting `true` (4 bytes) for 2 and `false` (5 bytes) otherwise.
At 0x38c6634 it supplies `abci_engine` and the selected string to
a call through 0x64e11e0. It returns 0x420 bytes followed by three
16-byte stores. The [census](census.json) checks the four literal
references, caller block, FDEs, helper hashes and all constructor calls.

| Input | Staged output before 0x5a07ec0 | Width |
| --- | --- | --- |
| +0 | +0 via 0x38c6590 | 0x420 to 0x450 |
| +0x420 | +0x450 | 8 |
| +0x428 | +0x458 | 8 |
| constant 0xf6401a | +0x460 | 8 |
| zero | +0x468 | 4 |
| +0x430 | +0x46c | 1 |
| +0x431 | +0x46d | 1 |

0x5a07ec0 reads through +0x450 and has a path at 0x5a07f2e returning
the high bit alone. The constructor skips both frees on that sentinel.
Otherwise it checks sizes at result offsets 0 and 24 independently,
passing the following pointer, size and zero flags to 0x635de30 for each
nonzero size. The final copy transfers 0x470 bytes to the destination.

If the first call unwinds, 0x5a09098 decrements the shared count,
calls the slow release on zero and releases the other saved pointer.
If the second helper unwinds, 0x5a09089 drops the assembled value.
Both paths join at 0x5a090b4. A second unwind reaches 0x5a090bc.

## Interpretation and comparison

[Independent Rust](src/lib.rs) models in-place state consumption,
a boxed job, an Arc and an optional pair of buffers. Registration is an
external ABI assumption. The prepare and drop helpers preserve call and
unwind shapes with opaque bodies. The model assumes jemalloc ownership
of any returned buffers. It does not implement the side effects of the
helpers. A nonzero seed gives the observed ordering. A plain u64 moves
three field displacements at +70, +86 and +121 despite an identical
322-byte extent. Neither the source type nor the meaning of the constant
is established.

Two fresh builds agree on each object. [bodies.bin](bodies.bin) stores
the unplaced constructor and cleanup. All fields below have width four
and addend -4. Other bytes are compared exactly.

| Offset in constructor | Kind | Target |
| --- | --- | --- |
| 62 | GOTPCREL | 0x64e80e8 → 0x38c6590 |
| 113, 242 | GOTPCREL | 0x64df508 → memcpy |
| 160 | PLT32 | 0x5a07ec0 |
| 194, 223 | GOTPCREL | 0x64df4a0 → 0x635de30 |
| 274 | PLT32 | 0x5a59a70 |
| 296 | GOTPCREL | 0x64e6eb0 → 0x5a8c0f0 |
| 304 | PLT32 | 0x5a57e10 |
| 312 | PLT32 | 0x63f0a50 → _Unwind_Resume |
| 318 | GOTPCREL | 0x64df4c0 → 0x1680cab |

The constructor has 288/322 raw equal bytes, 278/278 outside fields,
322/322 after placement. Cleanup 0x5a59a70 has 87/111 raw, 83/83
outside seven fields, 111/111 placed. It is already registered under
rust-core-p08-small-drops and receives no additional credit. Both have
unique complete FDEs, matching decoded CFI and LSDA bytes. Checks reject
a low-bit flip at every byte, each destination shifted by one, short
and long extents, swapped prepare and release targets and the plain
layout. The unit tests cover offsets, successful transfer and first-call
unwind with a mock registration. No captured binary or probe is run.
CIE identity, allocator and unwinder internals, data and vtable closure,
other helpers and complete ELF equivalence remain open. Next trace
the optional buffer production in [0x5a07ec0,0x5a0871c).

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, Python 3.12.3
and pyelftools 0.33. Locked offline release library, overflow checks,
one codegen unit, no LTO. [Compact output](offline.log).

```sh
p=research/work-items/RE-012-node115-slow-engine-constructor
bash "$p/build.sh" work/engine-a
bash "$p/build.sh" work/engine-b
for opt in '' -O; do
    python3 -B $opt "$p/census.py" work/engine-a work/engine-b >work/engine-check
    cmp "$p/offline.log" work/engine-check
done
cargo +1.95.0 test --release --locked --offline --lib --manifest-path "$p/Cargo.toml" --target-dir work/engine-a/target -j1
objdump -d -Mintel --start-address=0x5a08f80 --stop-address=0x5a090c2 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x38c6590 --stop-address=0x38c66ec artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a6bfb0 --stop-address=0x5a6c8ec artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a07ec0 --stop-address=0x5a0871c artifacts/node/115/hl-node
python3 -B -m pytest -q tests/test_register_census_delta.py tests/test_node_runtime_function_inventory_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For initial registration add --write to the census command, capture
stdout in offline.log, run python3 -B "$p/register.py" and make catalogue.
