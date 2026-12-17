# RE-006 #3915 · Linked cancellation after a failed modification

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `a177974826`. All ranges are ELF virtual addresses, end exclusive.
Two formerly uncompared [inventory](../RE-006-node115-orderbook-mapped-inventory/inventory.tsv)
entries now have independently compiled Rust comparisons. The
[modify path](../RE-006-node115-modify-cancel-replace/README.md) already
established the reason-2 dispatch. This packet checks both complete loop
bodies, including their different argument handling and unwind calls.

| Caller in 0x2c26ca0 | FDE | Tree cancel | Downstream removal | Raw | Outside RELA |
| --- | --- | --- | --- | --- | --- |
| 0x2c27aaa | 0x23def70..0x23df06a | 0x23cdb30 | 0x23cdf16 to 0x23ce3e0 | 227/250 | 226/226 |
| 0x2c282cc | 0x23df070..0x23df17f | 0x23cdf70 | 0x23ce383 to 0x23d0600 | 248/271 | 247/247 |

## Observations

The incoming RCX points at an order projection. The loop walks u64 IDs
at +0x38 up to length +0x40. Each call passes the book, user, current
ID, context, journal and reason 2. The first loop passes RSI unchanged
through RBP. The second copies 16 bytes plus a final dword to the stack
at 0x23df0c9..0x23df0d9 and passes the temporary. This distinction
motivates the two argument types in lib.rs. The ignored third argument
and the rest of the record remain opaque.

Both paths deallocate the ID buffer using capacity +0x30 times eight.
The second allocation uses capacity +0x58 times 32 and pointer +0x60,
skipping zero and the signed minimum sentinel. On unwind, the ID buffer
is released first, then the optional field is dropped by 0x243a3f0,
then control passes to _Unwind_Resume. The direct and indirect branches
remain distinct in the comparison. The first loop has a tail jump for
the second normal deallocation.

## Evidence

Two relocation-qualified functions, zero raw-equal functions and zero
unmatched among these two. The 12 four-byte fields remain zero in
bodies.bin. All have addend -4. The verifier binds each PLT32 call to
its specific FDE or the unwind PLT entry 0x63f0a50 and its named
JUMP_SLOT at 0x64ee178. All GOTPCREL calls and jumps reach 0x64df4a0
with RELATIVE addend 0x635de30. records.json retains individual bindings,
raw differences and caller bytes. The separately compared 30-byte
rust-core drop glue uses the same slot. It is already registered and
adds no credit.

The tree cancellation adapters in lib.rs expose the two observed calls
to a test receiver. Their internals and the receiver layout are harness
choices. No callee equivalence is claimed. The names children and
builders are inferences from the order layout. Cleanup order and offsets
are observable. The standalone projection has no full native ABI claim.

The first single-unit build inlined the cleanup and produced two
282-byte loops. With a shared addressable destructor, 16 codegen units
and LLVM cold call threshold 30, the compiler leaves the optional drop
out of line on unwind. An initial verifier offset for the dependency
jump was one byte late. Its object RELA starts at +0x19. The final
verifier checks all 13 fields and rejects 49 corruptions, including
crossed tree targets, changed reasons and placed displacements.

## Reproduction

Use Linux x86-64, Python with pyelftools, GNU ar and c++filt, and the
locked offline Rust 1.95.0 dependencies. verify.py builds two clean
release archives with PIE, save-temps, v0 symbols and overflow checks.
offline.log records the comparison and Rust tests. No captured code ran.

```sh
d=research/work-items/RE-006-i3915-linked-cancel-loops
python3 -B "$d/verify.py"
CARGO_TARGET_DIR="$PWD/work/child/target" cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Identity stays open. Next, recover the two tree cancels themselves,
including the lookup miss and recursive removal paths.
