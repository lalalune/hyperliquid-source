# RE-001 #3914 · Linked ABI decoders and panic paths at 0x38d3880–0x38d7f11

Component l1-shared. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 4e024ea5ff. Addresses are ELF VAs and ranges exclude the end.

Do the [14 object comparisons](../RE-010-node115-l1-shared-abi-decode/)
survive linking with the [reconstructed argument cache](../RE-001-node115-foundation-build-mode/)?
Does unwinding route a panic in the decoder differently from a panic during cleanup?

## Evidence

The dispatcher FDE [0x38bf120,0x38c044c) contains 15 direct calls to
these 14 bodies. Calls at 0x38bfcb2 and 0x38bfcce share 0x38d3880.
Action 9 at 0x38bfdd7 goes to 0x38d3490 and is outside this comparison.
Each function in offline.log has an exact target FDE and a rebuilt
STT_FUNC and FDE of the same size. Columns give node and linked start,
size, raw equal bytes, field count and exception call-site row count.

| Scope | Bytes | Raw equal | Equal outside fields | Fields |
|---|---:|---:|---:|---:|
| 14 L1 decoders | 17953 | 17128 | 16957/16957 | 249 |
| Alloy TokenSeq helper 0x3916b00 | 450 | 432 | 426/426 | 6 |

The two links agree on .text and all recorded results. The verifier first
rechecks the earlier object comparisons. It independently decodes the
instructions in both ELFs and joins them to the emitted .rela.text records.
The only masks are 255 four-byte operands. Each operands row in records.json
gives field offset, ELF relocation type, node and linked destinations,
linked symbol value and addend. There are 134 PLT32, 71 GOTPCREL, 22 PC32
and 28 TPOFF32 fields. For TLS the destinations are signed FS offsets.
The panic counter accesses at 0x38d392a and 0x38d3933 use -0x460 and
-0x458. The same two accesses use -0x20 and -0x18 in the rebuild.
The resolution checks cover the 32 prior bindings including five
16-byte SIMD masks, the memcpy and unwind imports and the local GOT targets.
The stripped node's symbol names are inferred from the rebuilt references.

## Exception handling

All 14 decoders use the personality reached via 0x64efa28 → 0x5cad7b0.
The CIE, CFA programs and all 748 LSDA bytes through the negative filter
terminators agree, including 99 call-site rows. Comparison resolves
CIE, code, personality and LSDA pointers and ignores trailing zero
DW_CFA_nop padding in the FDE program. The Alloy helper has no LSDA.

For example, in [0x38d3880,0x38d3987) the protected range at +18 spans
10 bytes and includes the call to 0x3897200. Action index 3 selects
filter +1 with a null type entry. The pad at +144 calls through 0x64dfe88
to 0x5bb19f0. The call at +188 through 0x64e0b20 has a cleanup landing
pad at +235. That pad calls the boxed payload drop at 0x38fec20.
Its protected range uses action index 1, filter -1, with an empty
specification. Its landing pad at +257 calls through 0x64df4c0 to
0x1680cab. These three pad destinations recur in all 14 decoders.
The source interpretation is catch, dispose of the payload if argument
initialization unwinds, and abort on a panic in that cleanup.

## Cache and negative controls

The original tuple stand-in and the reconstructed string accessor both
produce 107-byte functions. The stand-in loads the pair at offsets 0 and
8 and tests offset 16. The node and the string build load offsets 8 and
16 and test offset 24. The checker rejects the stand-in on those offsets.
The temporary harness substitutes src/node115-base/src/build_mode.rs
into its existing base crate and keeps cached_arguments out of line.
It preserves the original panic_message stand-in.

The cache at 0x64f01c0 starts with state 3. Its 32 initial bytes agree.
The Once vtable at 0x63fe250 has null drop, size and alignment 8, and
relative pointers to 0x1568980 and 0x155fd80. The location at 0x63fe278
agrees through the file bytes and once.rs line 219 column 20.
The call through 0x64df9f0 resolves to 0x5c87d50. The linked callback
shim, closure and Once call have matching extents of 78, 78 and 540
bytes and agree outside their own compiler relocation fields.

Each build rejects 2,826 mutations covering decoder and helper extents,
code samples, every field omission, redirected destinations on both sides,
and each compared unwind byte. Counts are in offline.log.

## Reproduce

Run at repository root on Linux x86-64 with Python 3.12, pyelftools 0.33,
Capstone 5.0.7 and rustc 1.95.0 (59807616e). The locked harness uses
release opt-level 3, overflow checks, ThinLTO and two codegen units.
Only the optional fetch needs network access. No executable under
comparison runs.

```sh
D=research/work-items/RE-001-abi-frames-38d3880
P=research/work-items/RE-010-node115-l1-shared-abi-decode
(cd "$D" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 fetch --locked --manifest-path "$P/harness/Cargo.toml"
W=$(mktemp -d work/abi-frames.XXXXXXXX)
bash "$D/build.sh" "$W"
python3 -B "$D/verify.py" "$W" >"$W/replay"
cmp "$W/replay" "$D/offline.log"
python3 -B -m unittest -v tests.test_l1_shared_abi_decode_115
objdump -d -Mintel --start-address=0x38d3880 --stop-address=0x38d3987 artifacts/node/115/hl-node
readelf -Wr "$W/a/release/core_writer_decoders"
```

Use --write on verify.py to regenerate records.json. It includes the raw
compiled bodies, both frame records, dispatcher sites and helper hashes.

## Limits

The helper table screens 26 destinations including 0x3916b00 once.
Ten match outside their own fields. Only 0x3916b00 gets the full
decoder checks. Transitive relocations, initialization, global data and
vtable closure remain partial. Sixteen helper extents differ, including
13 type-error constructors, panic_message, sdallocx and WordToken decode.
Next compare the 140-byte WordToken routine at 0x3918580 with its
144-byte linked candidate. No new window or component gate is claimed.
