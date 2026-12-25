# RE-002 #11390 · Rust core and std unwind programs

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b6d630bff3bc13168b74130e24bb48e812ec860c. The adjacent
sysroot-exception-tables packet bound text and LSDA but left the
compiler's frame programs untested.

## Evidence

Change types: non-ui

Test results: Two identical offline runs on Linux with Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7, GNU ar 2.42 and the published Rust
1.95.0 sysroot (MIT OR Apache-2.0). No new build or target execution.
From repository root run

```sh
p=research/work-items/RE-002-node115-i11390-a/sysroot-unwind-programs
python3 -B "$p/compare.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: offline.log pins the input replay, rustc and object digests.
The verifier replays the sibling's entire selection including text masks,
rejects any change in that log and takes only its 38 unique matches.
FDE columns give crate, object .eh_frame offset, target FDE VA, code
start/end (exclusive), LSDA VA, source/target/predicted hex, aligned raw
equal count, retained program length and omitted suffix length.

Proof of change: 1,454 of 1,872 aligned target FDE bytes equal before
fixups. All 38 records compare in full after computing the backward CIE
distance at +4 and signed PC-relative text and LSDA references at +8
and +17. No program masks. The final core object record at +0x40ec
has four additional zero bytes (DW_CFA_nop), consistent with alignment.
Only that record's length and suffix are adjusted. The retained 1,074
program bytes include any remaining padding. Both object CIEs map to
one 32-byte target CIE at 0x103d604 after resolving +19 against the
observed indirect personality slot 0x64efa28. Six single-byte changes
per FDE (length, three references, extent and first opcode) and CIE
slot/opcode changes fail equality.

Controller candidates are the logged FDE VA ranges of target hex length
and the single shared CIE, metadata only subject to deduplication.
No text credit, gate, compiler flag inference or complete library claim.
Next verify the slot's dynamic relocation and full personality dispatch.
Baseline make doctor passed. make verify reported a packet digest mismatch
for src/node115-agent-erase-state/nonce.rs and make catalogue-check
reported overlapping target windows before this change.
