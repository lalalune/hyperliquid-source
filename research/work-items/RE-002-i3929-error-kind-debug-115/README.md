# RE-002 #3929 · ErrorKind Debug and its signed string table

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is whether the 44-byte FDE at `0x17a08d0` uses the 42 Debug
names of Rust's `std::io::ErrorKind`. The earlier candidate for
`node115-dcopy-17a08d0` used a different enum's formatter. Both PC-relative
operands disagreed. Its original eight differences remain in the replay.

## Sources and replay

From the repository root on a machine with pyelftools, run

~~~sh
d=research/work-items/RE-002-i3929-error-kind-debug-115
python3 -B "$d/verify.py"
python3 -B "$d/verify.py" --rebuild
(cd "$d" && shasum -a 256 -c MANIFEST.sha256)
~~~

The first command uses only the retained objects, the #115 ELF, the prior
placement and the repository FDE decoder. The second rebuilds both entire
objects and compares the bytes before replay. Tested with Python 3.12.14,
pyelftools 0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2) on aarch64-apple-darwin
with the x86_64-unknown-linux-gnu standard library. The verifier records
the exact compiler flags and pins the Linux libstd archive to SHA-256
`2f4c8945547a8487dd6a5bf38cd94167a3566876006b9abda7544ba9825b9a95`.
The independent Rust probe instantiates the public Debug implementation.
The objects and relocated data include compiled Rust standard library
material from the Rust Project Developers, distributed under the included
Apache-2.0 license. The static reference selects the symbol by relocation.
Thin LTO, one codegen unit and saved temporaries retain the pre-link object.
The no-op linker only ends the compiler invocation. No linked image was
produced or run. The repository's MIT terms apply to the probe and verifier.

## Prediction and checks

The predictor receives copies of the text and read-only data sections
with the entire function and both switch tables zeroed. All layout
hypotheses were developed on this target. This tests whether the bytes
can be reconstructed independently of the fields under comparison.

* Two 47-byte forwarding formatters at `0x16a12b0` and `0x5c383f0` agree
  on the ordered 42 names and the locations of five mergeable strings.
  These five coincide exactly with the ELF SHF_MERGE entries in the
  compiled object. The remaining 37 names, in variant order, occupy the
  entire interval between the disjoint references to `Error` and
  `FieldSet corrupted (this is a bug)`.
* A third forwarding formatter at `0x17a21e0` references the adjacent
  User, Library and Remote tables. Place the compiled 336-byte length
  vector and 168-byte signed table immediately before that pair.
  For each name relocation, use the name address plus the relocation
  addend minus the slot address. For the two code relocations use
  table address minus four minus operand address. The result predicts
  all 44 code bytes and 504 table bytes with no masks.
* Seven copies of the length vector occur in .rodata. Only three have
  an immediately following signed table decoding every name. Choosing
  either other pair for even one operand fails. The wrapper build uses
  64-bit pointers and differs outside its own relocation fields. The
  replay checks every single-bit change of the function and signed table.
* The one-byte, alignment-one vtable layout at `0x64196b8` has a dynamic
  relocation at +24 to the function. This is compatible with the type.
  The full variant sequence and compiled table layout support attribution.
  The separate ErrorKind Display table has human-readable descriptions.

The existing length vector and names need no new coverage credit. The
evidence addresses only the Debug function and its table. It leaves
the exact original build flags, provenance of every caller, the rest
of libstd and whole-node equivalence open. See `records.json` for raw
differences and per-entry predictions and `offline.log` for the replay.
