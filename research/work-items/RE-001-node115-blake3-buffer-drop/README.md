# RE-001 #3929 · Flush on drop for BLAKE3 leaves

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Foundation, rust-std. Baseline b3cb0dcbab. Static ELF VAs, exclusive ends.

## Evidence

At 0x141abf8 and 0x141c04c the FDEs starting at 0x141abd0 and
0x141c010 call 0x141b0e0..0x141b1df. These are the only direct
E8/E9 sites found in .text. After the calls, the outer routines
release the vector and the 0x798-byte allocation. This matches the
size from the [leaf constructors](../RE-001-node115-abci-leaf-constructors/).

The callee skips a writer with the panic flag at +24 or zero length
at +16. At 0x141b10e it loads slot 0x64df510, relocated to
[BLAKE3 update](../RE-002-node115-blake3-update-link/) at 0x160b3a0.
0x141b123 sets the flag, 0x141b139 passes the inner writer at +32 and
remaining slice, and 0x141b13c clears the flag. 0x141b15d clears the
length before moving any remaining bytes through memmove at 0x141b174.

Two checked Location pointers distinguish the slice boundaries.
0x64c34d0 points to std/src/io/buffered/bufwriter.rs at 211:29.
0x64c3960 points to core/src/slice/index.rs at 1020:51. Both use
slice_index_fail through 0x64df570. The cleanup at 0x141b1cb calls
BufGuard::drop through 0x64df578 before resuming the unwind.

## Implementation and comparison

probe.rs instantiates the existing SnapshotRoot with BLAKE3 1.7.0,
retaining the root and optional-root drop functions. The object symbol
identifies std::io::BufWriter<blake3::Hasher> as the Drop specialization.
One complete STT_FUNC and S3 FDE 20 match, 219/255 raw and 219/219
outside nine four-byte PC32, GOTPCREL and PLT32 fields with addend -4.
There is one FDE match across .text. No raw-equal root or twin credit.
Two builds agree on all retained probe and std objects. bodies.bin
preserves the unlinked section. census.json contains the flags, input
hashes, mismatch offsets, references and both frame records. CFI excludes
placement fields, CIE references and trailing zero padding. All 44 LSDA
bytes match. Bit changes outside fields, redirected references,
truncation and corrupt CFI and LSDA are rejected.

The two caller comparisons fail by length, 252 vs 350 for the root and
268 vs 366 for the optional root. Their type labels remain inferred.
They have no registrations here. Linked helper bytes, dispatch inside
BLAKE3, personality data and whole-ELF identity remain open. Next test
whether retaining the ArrayVec destructor separately reproduces the
clear at +176 in the root landing paths. No gate change.

## Reproduce

Use Linux x86-64, rustc 1.95.0, Python 3.12, pyelftools 0.33, Capstone
5.0.7 and cached locked dependencies for the RE-010 l1-shared hash
harness. The script uses four Cargo jobs offline, ThinLTO and a no-op
linker. No captured binary or probe runs. From the repository root run

```sh
p=research/work-items/RE-001-node115-blake3-buffer-drop
mkdir -p work
python3 -B "$p/census.py" >work/blake3-buffer-drop.log
diff -u "$p/offline.log" work/blake3-buffer-drop.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use --generate to refresh the report and --register to add the window
through register_census_delta to dep-rust-std, then make catalogue.
