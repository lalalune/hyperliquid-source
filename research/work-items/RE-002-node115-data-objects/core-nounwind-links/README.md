# RE-002 #11363 · How do the two non-unwinding panic paths share dispatch?

Foundation, Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 89b2ef0d75e184bf884563de7e4027fed0f09b45. Static offline comparison.

## Evidence

Change types: non-ui

Proof of change: At ELF VA 0x1680cab cleanup passes a 36-byte string at
0x46e9bd through slot 0x64e1f28 to 0x1680e40. Cannot-unwind at 0x1680e23
passes 38 bytes at 0x46e9ec through 0x64e1f18 to 0x1680c90. Both wrappers
call 0x1680d00 through 0x64e1f20. The compiler-generated location objects at
0x6407a20 and 0x6407a38 give lines 225 and 233, column 5, with the same
77-byte path at 0x445a31. Their RELATIVE records were absent from the data
catalogue, as were the four GOT pairs including the formatter's secondary
call back to cannot-unwind via 0x64e0588. The location bodies already have
coverage. Branch reachability was not tested.

Runtime logs: records.json gives disassembly, input hashes, FDE rows, trial
and placed bytes, and offsets into decoded linked.hex. No captured code ran.

## Reproduce

Use Linux x86-64, Python 3.12, binutils 2.42, rustc 1.95.0 with bundled
rust-lld. Reuse the sibling chrono-writer-relocations release dependencies
and compile_object flags, including ThinLTO, PIE and 16 codegen units.
Rust core and allocator keep their upstream licenses.

```sh
make fde-index
p=research/work-items/RE-002-node115-data-objects/core-nounwind-links
python3 "$p/replay.py" work/target/assets-fees-book-jem/release/deps >work/nounwind.json
cmp work/nounwind.json "$p/records.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

The core CGU supplies both locations. The unmerged string pool origin
0x445867 places its +0x1ca reference at the observed path. A trial link
at GOT origin 0x6500000 measures slot offsets. Origin 0x64e1e78 places all
three adjacent internal slots together. The secondary formatter edge needs
another origin. Its first call uses a separately linked displacement to
0x64e1f30 for undefined rust_begin_unwind. That slot and callee receive no
credit. No target fields copied or masked.

## Results and limitations

Test results: Two builds agree across five complete FDEs (150 bytes).
All trial bodies differ. Twenty first or last byte flips differ. Propose
the ten windows in records.json, 32 raw GOT bytes and 144 raw .rela.dyn
bytes, with no additional text credit. Placement is conditional. Global
GOT order and whole ELF equivalence remain open. No gate requested.
Next compare the assertion operator switch table at 0x479368.
