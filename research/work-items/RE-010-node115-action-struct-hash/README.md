# RE-010 · SendMultiSig structure hash, field encoder and token cleanup

This follows the [signer entries](../RE-010-node115-action-signer-entry/README.md)
at `b56b3739f20687772415147121c61c6bdc816223`. The input is Linux x86-64
node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The question is which of the previously unequal structure hash and field
encoder bodies can be explained by the chain formatter and code generation.
All addresses below are ELF virtual addresses.

## Chain formatting

The SendMultiSig hash at 0x3bc9b20..0x3bca04e sets up a String writer
before reading the selector at +72. It loads a pointer from 0x6479890 and
a length from 0x458700 using the same index times eight. It calls the
formatter at 0x167fa70, then feeds the string, hash and nonce through
the same field encoder. The four values are Local, Sandbox, Testnet and
Mainnet. [compare_hashes.py](compare_hashes.py) verifies the actual
relocated pointers, bytes and lengths against the separate Rust definitions.

The [earlier adapter](../RE-010-node115-action-signer-entry/unmatched.json)
produced a relative offset table and 83 differing bytes outside relocations.
Compiling the Display implementation separately brought this to two
differences at offsets 319 and 330, with the pointer and length loads
reversed. Calling `Formatter::pad` within each match arm in
[chain.rs](chain.rs) gave the observed load order. The separate rlib
tests a code generation hypothesis. Its name and placement do not identify
an original crate boundary.

## Field encoding and cleanup

The call sites at 0x3bc9cb1, 0x3bc9d11 and 0x3bc9d52 use 0x64e0138,
which resolves to 0x169f9c0..0x16a0363. The standard link generates 2,505
bytes for that field encoder. A second experiment sets the LLVM aggressive
tail duplication placement threshold to one. Its 2,467-byte encoder and
184-byte exception table match. This experiment also reproduces the
in-place collection at 0x16a2020 and its call back into the encoder. The
same setting changes the inner signer to 1,288 bytes versus 1,300.
[negative.json](negative.json) preserves both unequal bodies, the original
target bytes and relocations. The registry replaces the unequal field
encoder row with the verified comparison. Its original record remains
in the [signer packet](../RE-010-node115-action-signer-entry/unmatched.json).

The Agent hash at 0x14ceb60..0x14cef8c still differs at 53 positions
outside relocation fields. The first difference at +934 is a branch to
a later cleanup block. In the target, the vector drop at +0x3c4 leads to
a resume call at +0x3cc. Another resume call follows the deallocation at
+0x400. Both resolve to the same PLT entry at 0x63f0a50. In the rebuild
a short jump at +0x3c9 shares the +0x3fa resume call. The exception tables
have 17 target call-site ranges and 15 rebuilt ranges. The two complete
bodies, both tables and five checked destructor call sites are in
[negative.json](negative.json). No Agent hash bytes receive credit.
Its separately checked temporary and recursive token destructors are
0x14c5020 and 0x1538a50. The corresponding SendMultiSig pair is
0x3d0c170 and 0x3d8fae0. Their dispatch tables and recursive destinations
distinguish the copies.

## Evidence

Change types: non-ui

Test results: Two links per configuration agreed on the extracted records,
including the negative comparisons. [replay.py](replay.py) repeated the
static signer probes and checked all four harnesses against the same
[98 triples](../RE-010-node115-action-signer-entry/entries.tsv). Each
verified 294 digests and recovery results and 100 field-name strings and
capacities. Only independently compiled Rust ran. The captured ELF served
as data for static analysis. No private keys or external services were used.

Proof of change: [records.json](records.json) binds the complete ELF FDEs
to STT_FUNC sections, LSDA bytes, direct calls, indirect slots, relevant
vtable entries and data. [rebuilt.hex](rebuilt.hex) contains the raw
object bodies. Every code relocation is a four-byte PC32, PLT32 or GOTPCREL
field with addend −4. Rebinding must recover the full target bytes. Each
comparison rejects a changed opcode, each field rejects a one-byte binding
shift and all 54 jump table entries reject a one-bit change. The two links
use the same generated source path to avoid compiler-generated symbol
differences. Across checkouts reproduction allows changes to anonymous
symbol hashes and promotion numbers in textual references.

| Configuration and ownership | FDEs | Raw equal bytes | Equal outside relocations | Fields | Equal LSDA bytes |
|---|---:|---:|---:|---:|---:|
| Standard, first-party SendMultiSig | 1 | 1,196/1,326 | 1,190/1,190 | 34 | 112/112 |
| Standard, dependencies | 8 | 1,883/2,112 | 1,868/1,868 | 61 | 236/236 |
| Alternate, dependencies | 5 | 3,373/3,677 | 3,337/3,337 | 85 | 344/344 |

Runtime logs: [Offline results](validation.txt) include input hashes,
tool versions, commands and both comparison and replay output. Run from
the repository root with the offline Cargo inputs described in the
[signer packet](../RE-010-node115-action-signer-entry/README.md).
[build.sh](build.sh) reuses its public recovery rlibs and driver, moving
only the chain definition out of the typed adapter. Both configurations
use rustc 1.95.0, edition 2021, optimization level 3, overflow checks and
ThinLTO. The alternate adds
`-Cllvm-args=--tail-dup-placement-aggressive-threshold=1` on the final link.

```sh
p=research/work-items/RE-010-node115-action-signer-entry
d=research/work-items/RE-010-node115-action-struct-hash
bash "$p/build.sh"
bash "$d/build.sh"
python3 -B "$d/compare_hashes.py"
python3 -B "$d/replay.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

These are separate per-function comparisons. No single tested configuration
reproduces all of the signer and encoder bodies. The primitive-types source
path at 0x64bd670 differs even though line 38 column 1 agrees. Other
uncompared callees and data, the Agent unwind layout, the inner serializer,
the batch collector and complete linked identity remain open. No gate is
requested. Can the inner serializer's 702-byte target be explained by the
boundary between tuple serialization and the nested action writer?
