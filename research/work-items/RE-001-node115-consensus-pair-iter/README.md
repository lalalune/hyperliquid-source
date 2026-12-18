# RE-001 #3929 · Which iterator consumes the pair at 0x2317460?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
References at f92be44fba. Consensus allocation, rust-alloc dependency.
Partial static result for one S3 extent with empty attribution. No gate change.

## Reproduce

From the checkout root with rustc 1.95.0, Python 3, pyelftools and Capstone:

```sh
p=research/work-items/RE-001-node115-consensus-pair-iter
python3 -B "$p/census.py" > work/consensus-pair.log
diff -u "$p/offline.log" work/consensus-pair.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

The only Cargo input is the locked offline jemallocator dependency from
RE-008-alt-global-votes. carrier.rs imports the MIT consensus ownership
views in RE-008-node115-consensus-writer-depth/cleanup.rs and retains
both Arc drops. probe.rs retains their pair and vector iterator drops.
The two compilation units are separate crates to expose the GOT edges.
Each build uses ThinLTO and 16 codegen units, retaining objects with a no-op
linker. No captured or probe execution. census.json pins inputs, compiler,
commands, probe object hashes, raw differences, field offsets and types,
destination VAs, caller bytes, FDEs and LSDA. bodies.bin contains compiler
sections, with offsets in the census. Regenerate via the same script with
--generate --register followed by make catalogue.

## Observations

All addresses are ELF VAs. Caller 0x2317460 computes remaining rows from
(end-current) >> 4 at 0x2317472 and scales its output index by 376 at
0x23174a8. It moves 16 bytes per iteration and calls 0x2827540 at
0x23174e9 and 0x231751b, on success and unwind. Both sites resolve from
instruction boundaries. The target FDE [0x2827540,0x282763c) agrees with
the S3 end and the 252-byte rustc IntoIter::drop symbol.

The loop decrements two distinct strong counts, taking the slow paths
through 0x64e4f98 and 0x64e4fa0. Their dynamic relative relocations
point to 0x5a8d7c0 and 0x5a8b3e0. Both compiled Arc::drop_slow bodies
match, including the second's further indirect call via 0x64e4cb8 to
0x5a8e7c0. Cleanup at 0x282760c directly calls pair drop 0x27816e0,
which also binds to the same two GOT slots. The same-shaped iterators
at 0x59d3250 and 0x59d5cb0 call 0x5945d90 and 0x5955380 instead.
Neither is registered here.

## Comparison and limits

The inference is Vec IntoIter destruction for a pair of shared handles
compatible with Arc<Envelope> and Arc<Vec<Entry>> from the consensus
views. Original Rust spellings and the surrounding message are unknown.
The root has 216/252 equal raw bytes, 216/216 equal outside nine four-byte
PLT32 or GOTPCREL object fields with addend -4. Each displacement is checked
against its target. Two builds have identical probe and carrier objects.
Ten matching helper bodies (including the Qc and timeout branches) supply
support only. They earn no new registry credit. A one-bit change at every
unmasked byte and each call field, truncation, CFI corruption and applicable
LSDA corruption are rejected. The frame check excludes address fields and
trailing zero padding, and checks the no-LSDA layout separately.

Two tree helpers remain negative. The 849-byte 0x524e570 destructor has
14 differences outside RELA. The 938-byte 0x51dda90 dying_next candidate
has 766. Their source bytes and differences are retained. No tree
relocation or unwind closure is claimed. Next compare their inlining
contexts. Full caller behavior, indirect callers, vtables, data, linked
unwind tables, dependency denominator and whole-ELF identity remain open.
