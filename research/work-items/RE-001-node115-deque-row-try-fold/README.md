# RE-001 #3929 · Which clone loop is at 0x251a960?

Foundation, rust-alloc. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source reference 0c6e1315a4. Static ELF virtual addresses with exclusive
ends. Only S3 row 22567 has empty attribution in this pair.

## Observations

The clone at 0x24f2b90 prepares four pointers and a zero counter at
0x24f2ded..0x24f2e19. Its call at 0x24f2e26 enters the 612-byte loop.
It then uses the remaining two slice cursors for the 654-byte loop.
These are all direct E8/E9 references found in .text, checked on
instruction boundaries starting from the caller FDE.

| Complete FDE | Calls from 0x24f2b90 | Raw equal | Equal outside object RELA |
|---|---|---:|---:|
|0x251a960..0x251abc4|0x24f2e26|584/612|584/584|
|0x2516380..0x251660e|0x24f2e79 and 0x24f2eaf|622/654|622/622|

0x251a9c0 tests the first cursor against its end. 0x251aaa4 switches
to the second pair at +16 and +24. Both loops advance by 48, load a
pointer at row +32 and a length at +40, and allocate and copy length
times eight. The zero-length branches instead use address 8. The stores
at 0x251aa52..0x251aa74 preserve the first 24 bytes and install length,
pointer, length. 0x251aa36 decrements the remaining quota. Exhausting
the quota returns one and exhausting both slices first returns zero.
0x251aba9 loads 0x64411a8 on counter overflow. Its RELATIVE relocation
points to the 91 bytes at 0x4354fc naming core/src/iter/adapters/enumerate.rs
in rustc 59807616e, line 141 column 17.

## Inference and comparison

The compiler identifies alloc::collections::vec_deque::Iter::try_fold
under Cloned, Take and Enumerate inside VecDeque::write_iter. The second
body is Iter::fold with a map adapter. Only try_fold is registered.
The second is supporting evidence for S3 row 22527, already attributed
by neighbours. Neither has another matching full FDE under its masks.
The caller already has a separate twin registration. No credit here
for the caller or the companion.

probe.rs uses [u64; 3] and Vec<u64> as layout representatives. It
exposes the valid Vec allocation size bound to LLVM when cloning
the slice. A second compile with --cfg control omits this fact,
retains size checks and emits 807 bytes for try_fold. The explicit
bound and inline threshold 400 are probe choices. The original field
types, source annotations and inlining settings remain unknown.

Two builds produced identical objects. bodies.bin holds unmodified
compiler sections. census.json records every differing position and
all four-byte PC32 and GOTPCREL fields with addend -4. The check
resolves the cross-object Location, memcpy import at 0x64df508 and
the three relative slots for malloc, add overflow and allocation
failure. The two CFI programs match their respective object programs
after excluding placement, CIE references and trailing zero padding.
Neither has an LSDA. Controls flip a bit at every position, reject
redirection of each field, truncate the object body and damage CFI.

## Reproduce

Use Linux x86-64, Python 3.12, pyelftools 0.33, Capstone 5.0.7,
rustc 1.95.0 and cached RE-008-alt-global-votes dependencies from
its locked harness. The script builds offline with four Cargo jobs
and ThinLTO and retains the objects with a no-op linker. No captured
program or probe runs. From the repository root run

```sh
p=research/work-items/RE-001-node115-deque-row-try-fold
mkdir -p work
python3 -B "$p/census.py" >work/deque-row-try-fold.log
diff -u "$p/offline.log" work/deque-row-try-fold.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

Use --generate for the saved comparison and --register for the
rust-alloc shard through register_census_delta, then make catalogue.
No raw-equal root, one relocation-qualified root. The full allocator,
panic bodies, linked data and unwind placement remain open. There is
no vtable operand in either body. No gate change. Next compare the
924-byte caller itself with all three fold destinations bound.
