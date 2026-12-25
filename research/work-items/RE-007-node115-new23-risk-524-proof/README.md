# RE-007 #3916 buffered OutcomeEntry placement and unwind on #115

Tested base 989d665b6bf56d0d1cff0bdaa12b744fb720b766, Linux x86-64
artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static only. Risk assignment, catalogue component exchange, existing row
node115-risk-settled-rmp-3c02f50. No new coverage, registry or gate edits.
The earlier RE-007-risk-settled-rmp checked expected destinations and
decoded CFI rows. Here the question is whether other code and adjacent
frame data predict all differing fields without reading their values.

## Replay from repository root

Use fresh work/risk524, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7,
rustc 1.95.0 Linux x86-64. Cargo uses the locked local patches, release
ThinLTO, 16 codegen units, overflow checks and two jobs. build.sh tests
ordinary sources and saves post-ThinLTO objects with the previous packet's
two scratch-only hints (inline write_f64, outline serialize_newtype_struct).
The unhinted direct writer measured 398 versus 404 bytes. Direct writer
identity is outside this proof. No original compiler configuration inferred.

```sh
p=research/work-items/RE-007-node115-new23-risk-524-proof
bash "$p/build.sh"
python3 "$p/verify.py" >work/risk524/replay.log
cmp "$p/offline.log" work/risk524/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --check src/node115-risk-settled-rmp/tests/buffered.rs
```

offline.log includes object hex, target writer and frame hex, selected
disassembly, and ELF RELA offset, numeric kind, symbol and addend.
Only local .llvm. suffixes are omitted in relocation display because
they varied between builds. Symbol comparisons use full names.

## Independent placement

Searching .text at every byte with only four-byte object relocation
fields excluded gives three outer candidates, two inner, one write_str
and 35 reserve candidates. Thus body similarity alone is ambiguous.
Each selected body must also have its exact extent in .eh_frame via
.eh_frame_hdr. Capstone checks complete linear decoding and local direct
branch boundaries on both pair callers, the writer and write_str.

* The separate sequence calls at 0x415b597 and 0x413f997 select
  0x3c02f50 and 0x3c04aa0 respectively (RE-007-risk-outcome-pairs).
  The latter predicts the outer call at 0x3c02fd8.
* The unique 532-byte write_str at 0x41c6610 supplies six PLT32 calls
  to the identical reserve symbol used nine times in OutcomeEntry.
  All six select 0x43bd910. No outer operand participates in selection.
* For 0x3c02f50..0x3c0324f, 735/767 raw and 723/723 fixed bytes
  agree. All 11 signed PLT32 values equal S + A - P with A = -4.
  This accounts for 767/767 bytes without rewriting instructions.
* The next writer's FDE at 0xe4ffb8 minus the 76-byte object record
  predicts 0xe4ff6c. Its neighbor shares the first 24-byte CIE at
  0xca6ed8, identical to the object's CIE. The backward CIE distance
  and PC32 initial location account for all seven differences (69/76
  raw, 76/76 explained). Both predictions are checked against the
  actual frame. The verifier rejects one low-bit flip at every byte
  of both inputs including all field bytes, 843 independent controls.

## Rust behavior and limits

The only source addition, tests/buffered.rs in src/node115-risk-settled-rmp,
imports the real binary module. This repeats its three tests in the
integration harness, giving four distinct tests total. Passing None to
serialize_seq forces rmp-serde 1.3.0 to buffer a named entry. The test
checks the sequence count, outer keys, exact NaN payload and UTF-8
length headers on both sides of 32, 256 and 65536 bytes. The nested
spec bytes use the existing serializer as a fixture. The target loads
+168, emits cb, byte-swaps at 0x3c03067 and passes +152/+160 to
write_str, which compares against these thresholds at 0x41c6627,
0x41c6688 and 0x41c6722. Field names and business meaning remain
inferred. No execution of target code or proof of nested helper
relocations, allocator behavior, full unwinding or whole-node identity.

make doctor passed. make verify failed on an unrelated packet digest
for src/node115-frame-stream/src/lib.rs on the tested base. An earlier
checkout f9da05f51b reported src/node115-agent-erase-state/nonce.rs.
An initial in-file test invalidated a pinned main.rs digest, so that
edit was removed and the separate integration test used instead.
