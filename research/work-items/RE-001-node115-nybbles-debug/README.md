# RE-001 #3929 · Formatter for the two add_leaf keys

Target Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, vendored-crates. Base d71af928c7. Does licensed nybbles code
reproduce the empty-attribution S3 extent [0x5bcc570, 0x5bcc6b2)?

## Observations

All addresses are ELF VAs. The FDE [0x5bcc1b0, 0x5bcc3ac) takes the
formatter address at 0x5bcc2aa (48 8d 05 bf 02 00 00). It stores RAX
at RSP+8 and RSP+24 beside R15 and R13, then loads the format at
0x440cf5 containing "add_leaf key " and " self.key ". This is one
positive xref. No whole-program xref completeness is assumed.

The formatter starts with the machine-word nibble count at +0.
Zero branches to 0x5bcc699, which tail-jumps through vtable +24
with length 11. Nonzero uses the four following limbs, shifts by
256 minus four times the length, selects halves across the 32/33
boundary, stores the width at 0x5bcc66f and calls through 0x64df6f0.
The library contract limits valid lengths to 64. No invalid-length
behavior or runtime test is inferred.

[comparison.json](comparison.json) records all four compiler fields
and raw differences. Three PC32 fields point at LowerHex 0x5bd39f0,
the width template 0x940a3c and empty string 0x940a31. Both data
records compare byte for byte with compiler sections. The GOTPCREL
field points at 0x64df6f0 with RELATIVE addend 0x1680500 (registered
core::fmt::write). Each field has width four and addend -4.
The target FDE extent and the entire object symbol both measure 322 B.
309 raw bytes agree. All 306 bytes outside fields agree. debug.bin
is the unplaced compiler section. No target operand was inserted.

## Inference and controls

The local licensed nybbles 0.4.9 Nibbles Debug impl at
src/node115-db/vendor/nybbles-0.4.9/src/nibbles.rs:98 and ruint 1.20.0
give both this body and its 428-byte LowerHex helper in one ThinLTO
build. The helper has 396/396 non-relocation bytes equal. It already
belongs to [an earlier packet](../RE-002-node115-ruint-hex-link/) and
gets no additional credit. Its eight relocation destinations and the
empty branch's dynamic vtable target remain unchecked here.

Development controls used the same function pointer in a release library.
nybbles 0.4.9 with ruint 1.21.1 gave 233 B, and nybbles 0.4.8 with
ruint 1.18.0 gave 331 B. With the recorded versions the library gave
322 B but only 348 B for LowerHex. Two separate ThinLTO binary builds
reproduce both comparisons. These are compatible versions, with the
actual source lock and feature set unresolved. Replay rejects a changed
opcode, a changed LowerHex displacement and truncation by one byte.
No gate change. The caller, remaining trie operations, CFI and full
data and linked-image identity are separate work.

## Reproduce

Linux AMD64, cargo and rustc 1.95.0, Python 3.12.3, pyelftools 0.33.
The new MIT harness takes a Debug function pointer. No executable is run.
Use the lockfile with cached dependencies or cargo +1.95.0 fetch --locked
for the manifest. From repository root, using separate output directories,

```sh
p=research/work-items/RE-001-node115-nybbles-debug
python3 -B "$p/verify.py" --check work/ny-thin-a > work/ny-a.log
python3 -B "$p/verify.py" --check work/ny-thin-b > work/ny-b.log
diff -u "$p/offline.log" work/ny-a.log
diff -u work/ny-a.log work/ny-b.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Generation uses --record and --register instead of --check, then
make catalogue. See [offline.log](offline.log) for the comparison output.
