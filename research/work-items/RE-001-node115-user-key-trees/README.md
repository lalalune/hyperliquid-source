# RE-001 #3929 · Nested key trees at 0x2472e20

Foundation allocation, rust-core dependency. Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base cb004cfcfe. The S3 residual ledger has no attribution for
0x2472e20..0x2473276. Can a single source build explain both the
inlined tree walk and the out-of-line cleanup of the same field?

## Observations

Addresses are ELF VAs with exclusive ends. Three direct calls at
0x2abb947, 0x2c9f137 and 0x2dfe257 and a tail jump at 0x2c844b9 pass
the field at +8 on the signed minimum arm. census.json records the
caller prefixes and the complete callee FDE. Its 1,110 bytes match
one core::ptr::drop_in_place for BTreeMap in the probe. No other FDE
matches that symbol outside those fields.

At 0x2472eda the value stride is 56 bytes and the value array begins
at +96. The niche at value offset zero selects 0x2474d20 with +8
or deallocation of 32-byte rows. At 0x2472f20 another tree starts at
+32. Its leaf length is read at +230, consistent with eleven 20-byte
entries. Normal cleanup inlines that tree walk. The exception path at
0x247324a adds 32, then calls 0x2428250. That body uses 0x2447f90.
The outer iterator calls 0x244c950. Their bodies are both 938 bytes
but bind to distinct symbols. The cleanup guard is 0x2433fc0.

## Independent build and comparison

The inferred row combines L1Map of a 20-byte key to u64 and a
unit-valued BTreeMap with a 20-byte key. The eight-byte outer key,
key semantics and original Rust names remain unknown. The User alias
denotes a layout hypothesis. Keeping both IntoIter::next instances
reproduces this combination of inlining and separate cleanup.
Omitting the inner next leaves a 302-byte root and fails the extent.

| VA | Role | Raw equal | Relocations | Equal outside fields |
|---|---|---:|---:|---:|
| 0x2472e20 | Root | 1064/1110 | 12 | 1062/1062 |
| 0x244c950 | Outer advance | 906/938 | 8 | 906/906 |
| 0x2474d20 | First tree | 821/845 | 6 | 821/821 |
| 0x2428250 | Second tree | 136/139 | 1 | 135/135 |
| 0x2447f90 | Inner advance | 906/938 | 8 | 906/906 |
| 0x2433fc0 | Guard | 977/1014 | 10 | 974/974 |

Only the first row is registered. The guard already has attribution
and the other helpers already have windows. bodies.bin is the complete
unlinked root. Its 12 four-byte fields have addend -4, with PLT32,
GOTPCREL or PC32 relocations. Every operand and resolved destination
is recorded. The source paths and Location fields at 0x642fba8 and
0x642fc20 agree with alloc/src/collections/btree/navigate.rs at
600:48 and 198:39. Runtime GOT slots and the unwind import are checked.
The root and four helpers with exception tables agree on LSDA bytes
and CFI programs after trailing zero removal. The second tree's CFI,
CIE identity, personality, runtime code, indirect references, further
data and whole-ELF placement remain open. No gate change. Next check
whether the other map variant in the callers uses the same row.

## Reproduce

From the repo root on Linux x86-64 using rustc 1.95.0, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. The verifier builds jemallocator
offline from the locked upper-struct-drop-glue harness, then compiles
the probe twice with two codegen units, ThinLTO and overflow checks.
The linker is disabled. No captured code or probe executes.

```sh
p=research/work-items/RE-001-node115-user-key-trees
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

Use `--generate` to create evidence and `--register` followed by
`make catalogue` to register in dep-rust-core-02. offline.log
includes the short-body, omitted-iterator, opcode and all twelve
redirect controls. Redirects pass the masked byte test alone and
fail the destination check.
