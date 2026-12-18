# RE-001 #3906 · Validator action JSON object visitor

Foundation, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 3c416e953e. Can the independently authored Rust model used
for the sequence visitor also explain the complete object arm and
distinguish its error cleanup paths?

## Evidence

ELF VA [0x3727290,0x37275b6), FDE 0x1202694. The parent at 0x402d190
references ValidatorL1VoteTracker and calls 0x3c787b0 twice. That
dispatcher calls the object visitor at 0x3c789e2. The visitor calls
0x4730180 for the key and 0x3f49d00 for the value. The former leads to
the D Q C P G O E tag table, checked against the seven compiled
referents. The latter calls 0x4050b60, which references ActionTracker.
The row stride at 0x3727300 is 304 bytes. Collection at 0x3727491
shares 0x3cb9810 with the sequence arm.

The key error branch at 0x3727363 goes to vector cleanup. The value
error at 0x37273a5 first reaches a call to 0x36dfda0 at 0x37274cb.
The compiled symbol identifies the latter as key destruction. The
unwind paths also distinguish dropping the pair (0x36d05d0), the key
(0x36dfda0), and the vector (0x36d25d0). The duplicate branch at
0x37274a5 reaches the 13-byte duplicate key string at 0x79dce8.

## Implementation and comparison

Reuse the MIT ordered vote declarations and Rows::visit_map in
RE-001-node115-foundation-json-validator-action-rows from ba4422d388.
The earlier packet registered the sequence arm at 0x37716b0.
The reader also instantiates the global vote type. An exploratory
wrapper ordering only by tag and retaining a separate vote iterator
produced 893 bytes with 16 units. Several inputs changed together,
so this miss does not isolate ordering or codegen as the cause.

Two clean builds give identical object SHA-256, 732/806 raw bytes
equal and 726/726 equal outside 20 four-byte PC32, PLT32 or GOTPCREL
operands with addend -4. bodies.bin contains the unlinked compiler
output. census.json records each operand, name, destination, GOT
resolution and separate comparisons for ten helpers. All ten qualify
after their own relocation exclusions. The checker rejects a one-byte
shift, truncation, extension, a low-bit flip at each offset and five
incorrect call destinations that survive masking. The 92 LSDA bytes
match. CIE and FDE checks exclude the personality, CIE delta, initial
PC and LSDA pointer fields and validate the personality slot separately.

The key and value roles are inferred from the compiled instances and
xrefs. Original type identities, nested relocation bindings, data,
vtables and whole-program identity remain open. No credit for helpers,
twins or gates. Next check the value reader's internal bindings against
the derived struct instance.

## Reproduce

Run from the repository root on Linux x86-64 in fresh build directories.
rustc 1.95.0 (59807616e, LLVM 22.1.2), Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU binutils 2.42. The source packet pins Cargo.lock,
offline release ThinLTO, 16 codegen units, overflow checks and v0
mangling. Static only. No captured program or generated reader runs.

```sh
s=research/work-items/RE-001-node115-foundation-json-validator-action-rows
p=research/work-items/RE-001-foundation-vote-object-3727290
(cd "$s" && sha256sum --quiet -c MANIFEST.sha256)
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$s/build.sh" "work/iter21/clean$i"; done
python3 -B "$p/check.py" work/iter21/clean1 work/iter21/clean2 >work/iter21/runlog
cmp "$p/offline.log" work/iter21/runlog
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture adds --write to check.py and --register to census.py.
