# RE-001 #3914 · upper nonce and NodeRole readers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Review base `28fec5fc4fa3db95c0c5cdac9c0c523482d140f4`. Six existing
l1-shared entries change source and relocation evidence. No new windows
or progress gates.

## Observations

The nonce readers compare length 5 and all five bytes of `nonce`.
The two 58-byte functions store tag 9 on success. On failure each
supplies a one-element list of expected field names and calls the local
error helper. The table pointers are RELATIVE relocations to distinct
copies of the same text. Byte readers first convert invalid field names
with String::from_utf8_lossy and release owned storage on both paths.

| FDE starts | Table | Literal | unknown_field | custom |
| --- | --- | --- | --- | --- |
| 0x469a190, 0x469a280 | 0x6492c78 | 0x7da3d2 | 0x2f7fe00 | 0x3046740 |
| 0x50ba870, 0x50ba930 | 0x64a11b0 | 0x91b6e1 | 0x47d2c90 | 0x4892290 |
| 0x469a0e0 | 0x6492c78 | 0x7da3d2 | 0x45a8ef0 | 0x46f32c0 |

The 234-byte NodeRole visitor at `0x57c3c90` switches on length minus
five with an unsigned bound of 21. The 22 signed displacements at
`0x935158` map lengths 5, 12, 13 and 26 to +161, +33, +70 and +111.
All other entries select the error block at +188. The four expected
names at `0x64b09b8` are bridge-voter, reference-oracle-publisher,
outcome-voter and visor, in tag order. The overlapping 16-byte chunks
match the publisher name at offsets 0 and 10. The unknown-variant
path at `0x4effa40` calls the custom error constructor at `0x4fb3e30`.

The earlier [wave-2 harness](../RE-001-node115-first-party-debug-wave2-census/harness/src/main.rs)
used a model error type. This build uses vendored rmp-serde 1.3.0,
serde 1.0.229 and serde_json 1.0.154. Rust names, types and package
versions are reconstruction choices. The two MessagePack copies use
different local VAs for equivalent callees. No enclosing type or wider
decoder ownership is inferred.

## Evidence

Change types: non-ui

Test results: From the repository root with GNU binutils 2.42, Python 3.12.3
and rustc 1.95.0 (59807616e), run

```sh
d=research/work-items/RE-001-node115-l1shared-high-readers
python3 -B "$d/verify.py"
python3 -B -O -m unittest -v tests/test_l1_shared_high_readers_115.py
(cd "$d/probe" && CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$(mktemp -d)" cargo +1.95.0 test --offline --locked)
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Two isolated offline ThinLTO builds produce the same
four object sections and records. bodies.bin concatenates unmodified
sections, with offsets in records.json. The two nonce string readers
match 50/58 raw bytes each, the MessagePack byte readers 164/188 each,
the JSON byte reader 138/162 and NodeRole 215/234. Together they match
**781/888 raw and 780/780 non-relocation bytes**. The registration
removes 83 bytes of raw credit from the previous 864. Original census
records remain the attribution evidence.

All 27 four-byte fields are listed by group. The verifier checks object
and linked kinds, then decodes the respective instruction in both ELFs.
The stripped node has no static text relocation records. PC32 loads
resolve to the jump table, comparison literals and field lists. PLT32
calls resolve to the matching error functions or to a PLT jump whose
JUMP_SLOT names _Unwind_Resume. GOTPCREL calls follow each RELATIVE
pointer. We compare complete endpoint FDEs outside their own relocation
fields and resolve the error functions' format strings and callbacks.
Only the six readers receive credit.

The default allocator build failed the cleanup check. Its sdallocx
spanned 152 bytes and lacked the page-alignment test. In the vendored
jemalloc source, free_fastpath_nonfast_aligned checks profiling alignment
when config_prof and check_prof are true. Enabling the profiling feature
of tikv-jemallocator 0.6.0 reproduces the test and all 149 bytes outside
four link fields at `0x635de30`, reached via slot `0x64df4a0`. The two
table references, relaxed TLS immediate and slow-path branch are recorded
separately. This does not establish whether profiling ran on the node.
The allocator slow-path body, TLS layout, table contents, transitive calls
and unwind metadata remain open.

Runtime logs: [offline.log](offline.log) contains the reproduction commands
and 82 mutation checks. [records.json](records.json) preserves the raw
differences and linked bytes. No captured executable ran.
