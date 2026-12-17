# RE-001 #3906 Foundation TAR_COMPLETE attempt

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `3b08f94ed` plus the MIT [fu module](../../../src/node115-base/src/fu.rs).
What path reaches the file utility at `base/src/fu.rs:256:23`, and what
happens to an ordinary error return?

## Static observations

The [closure](../RE-001-node115-foundation-closure/) identifies this unregistered
reference. The complete ELF FDE spans `0x4468b70..0x4468c17`. The two
formatters at `0x43cd590` and `0x46dd7f0` read pointer and length at
+8/+16 and +0/+8 respectively. Both tail-call the same pad slot.
The second argument at `0x648b938` has length 12 and a RELATIVE pointer
to TAR_COMPLETE at `0x7d2298`. The template at `0x43aa84` inserts one
literal slash. Formatting through `0x64df6e8` creates the owned string.
The call at `0x4468bc9` passes its slice and the Location at `0x63fc108`
through `0x64e09e0` to [the marker operation](../RE-017-node115-evm-marker-writer/)
at `0x1505a50`. A nonzero return calls the first method through the object
table. Both paths release the formatted buffer when allocated. The
landing pad releases it and resumes unwinding.

A borrowed String and a static str reference reproduce both formatting
layouts. Dropping an anyhow result reproduces the conditional call.
The new function preserves the directory spelling and ignores a returned
error. The inferred Rust types are compatible with the observed ABI.
The [comparison boundary](ensure.rs) supplies the callable type only.
No callee implementation, filesystem success or caller provenance is claimed.

## Comparison and replay

The first format! expression with a dereferenced directory produced 176
bytes, keeping capacity in a register across the operation. Calling
std::fmt::format directly loads capacity during cleanup and produces
167 bytes. [Compiler bytes](rebuilt.hex) and [raw comparison](records.json)
give 128/167 equal bytes and 127/127 equal outside exactly ten four-byte
relocations (five PC32, four GOTPCREL and one PLT32). The verifier follows
each operand, checks both formatter bodies and checks the template,
string, Location, GOT slots and unwind import. The source Location is
`fu.rs:15:27`. Its path and coordinates differ from the target.
This is one normalized window. No extra formatter coverage, independent
placement, unwind identity, full allocator comparison or gate change.

From the repository root with Python 3.12.3, rustc 1.95.0
(59807616e 2026-04-14) and the calendar replay's locked crates cached:

```sh
p=research/work-items/RE-001-node115-foundation-tar-marker
bash "$p/build.sh"
python3 -B -m unittest -v tests.test_foundation_tar_marker_115
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline output](offline.log) covers the ThinLTO comparison, mutations
at every body byte, five data corruptions, a wrong addend, truncation,
and success and error paths with an injected callback. The probe uses
edition 2021, opt-level 3, checked overflow, tikv-jemallocator 0.6.0 and
vendored anyhow 1.0.86 under their upstream terms. No captured program or
comparison executable runs. The marker operation and the upstream caller
remain separate reconstruction questions.
