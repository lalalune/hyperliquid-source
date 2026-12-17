# RE-015 #3909 duration promotion in one Rust build

Component constants, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2d8f0b6cfa8d79142705eb067cb78b8dcb22eef9. MIT, adapted from
duration-row-link and duration-recursive-sort. Sysroot core and alloc
MIT OR Apache-2.0. Static comparison only.

## Evidence

Change types: non-ui

Proof of change: duration-row-link reproduced eleven functions but
emitted a 1489-byte drift sort that called a separate merge. The
higher global import limit of duration-recursive-sort expanded bulk
construction to 1985 bytes. With the nine-unit rlib unchanged, direct
ThinLTO to import merge, sqrt_approx and swap_nonoverlapping_chunks
into the drift unit. These are source symbol names from the compiler.
The workload contains no target addresses or bytes.

ELF VA 0x3cc855f calls 0x387e760 on the large flat miss. This build
retains the 718-byte collector at 0x3dcbe40, the 1459-byte bulk_push
at 0x353a200 calling 0x3654490 and the 2076-byte drift at 0x3deffc0
together. Slot 0x64e9240 leads to 0x36f0d60, which calls that drift
definition. Four calls through 0x64e9818 reach 0x42be030 with a
direct edge back to drift. The other sort and tree helper definitions
also come from this same invocation. The argument layout remains
a discriminated key and four opaque words in each 48-byte row.

Runtime logs: offline.log records actual source commands and hashes,
baseline bytes, complete .eh_frame ranges and file offsets, target
disassembly, compiler sections, symbol references and JSON counts.

## Reproduce

From repository root with work/ present. Python 3.12.3, Capstone
5.0.7, binutils 2.42, rustc 1.95.0. Standalone probe without Cargo.
Never load the temporary cdylib with its compile-only allocator ABI.

~~~sh
p=research/work-items/RE-015-spot-mark-callers-115/duration-unified
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked --manifest-path src/node115-spot-mark-codec/Cargo.toml
~~~

## Implementation and comparison

Test results: two independent builds agree across twelve complete
FDEs, 11764 bytes, three raw equal and nine equal after placement.
322 different raw bytes, 82 PC-relative fields at observed destinations
(S-4-P), zero masks and zero residuals. Reject every byte flip, field
perturbation and truncation. All 14 codec tests passed. Baseline
make verify and make catalogue-check passed.

## Results and limitations

Controller should use as joint evidence for rust-alloc candidates
0x387e760, 0x3dcbe40 and 0x3654490. Preserve all overlapping credit.
No new denominator or gate requested. This establishes one possible
compile configuration. Original flags, final linker layout, external
implementations, payload semantics and whole ELF remain open. Next
check the internal calls with an independent ELF linker.
