# RE-008 #3928 — active epoch signer rejection and error destruction

Staking, Linux x86-64 hl-node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Static ELF and independent MIT Rust comparison. No captured execution.

## Result

The parent packet's third direct call reached an 11-byte black-box function.
This probe replaces the entire surrogate enum and its Drop implementation
with the RE-005 error model. One archive now supplies the complete matching
signer caller and **all three direct callees**, including compiler-generated
drop glue. No new registration or gate requested. These four indexed FDEs
already have separate coverage. See the parent focused-records.json and
RE-005-node115-error-drop-glue/records.json. The seed catalogue is empty.

| ELF VA, end exclusive | Bytes | Raw equal | Equal outside RELA |
|---|---:|---:|---:|
| 0x36c8430..0x36c8776 |838|829|826/826|
| 0x4551810..0x455192b |283|283|283/283|
| 0x37c5530..0x37c5759 |553|537|537/537|
| 0x36dae30..0x36db17a |842|788|778/778|

One raw and three relocation-qualified bodies, zero unmatched in this
selection. The only exclusions are 23 four-byte RELA operands enumerated
in offline.log with source and target hex, hashes and resolved target VAs.
Caller PLT32 fields +190, +580 and +679 resolve to the archive's search,
iterator and local drop definition respectively. Target calls are at
0x36c84ed, 0x36c8673 and 0x36c86d6. All four destructor tables are checked
by comparing 225 PC32 case destinations relative to their function start.

## Observations and inference

At 0x36c855e the caller writes u16 155 and clears a qword at stack +8,
then jumps to 0x36c86d3. At 0x36c86cd it writes u16 43. Both pass rsp
to the same destructor and return false. After the signed upper split at
239 the destructor subtracts 61 and checks unsigned index >155.
43 underflows and branches to 0x36dafea. For 155 the index is 94,
so slot 0x79bb38 holds 0x02f3f62a relative to 0x79b9c0, also reaching
0x36dafea (three pops and ret). Neither path frees a payload.

I interpret these as missing epoch and absent signer. E155(Option<u64>)
models the observed zero field. E0([u128;6]) models the parent's 112-byte,
16-aligned storage. Neither filler type is uniquely established. The first
experiment with unchanged E0 and threshold 75 gave 854 caller bytes and
723 destructor bytes. With revised alignment, threshold 130 still gives
841 destructor bytes. See variants.log for the measured sizes in hex.
The compilation settings are experiments, not recovered build provenance.

## Evidence

Change types: non-ui

Test results: Run from the repository root using rustc 1.95.0 (59807616e),
GNU ar/nm 2.42, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.

```bash
p=research/work-items/RE-008-i3928-staking-rebuild-epoch-dual-edge/signer-error-dispatch
bash "$p/replay.sh"
sha256sum -c "$p/MANIFEST.sha256"
```

prepare.sh composes the parent probe, RE-005 candidate and the vendored
RE-010-node115-error-drop-copies manifest and lock under work/i3928/model.
The measured run populated dependencies with cargo +1.95.0 rustc --release
--offline --locked --quiet -- -Awarnings -Ccodegen-units=4
-Cllvm-args=--inline-threshold=75 and ran bash "$p/replay.sh" --reuse-deps.
The default builds dependencies offline first. No node symbols are linked
into the Rust archive. To reproduce variants run compile.sh from that model
directory with 75, 105, 130, 160 or 185 and inspect ../direct<number>.a
with nm -S -C. The measured threshold is 160.

Proof of change: Two rustc ThinLTO builds compared byte-identical with cmp.
check.py parses target FDEs via the parent's Image reader, follows actual
caller relocations and checks all four full extents. It rejects one bit
flip at each of 2424 unmasked byte positions, each redirected operand
and a changed displacement for each table cell.

Runtime logs: offline.log and variants.log in this directory. Repository
checks are recorded in validation.log. Full suite assigned to coordinator.

## Remaining gaps

Iterator panic location contents and the allocator, unwind, nested error
and I/O helper implementations are outside this comparison. Only their
reference fields are checked here. Other error variants, exception tables,
caller integration and whole-ELF identity remain open. Next compare the
nested drop at 0x36dfe60 in this same archive and check its call edges.
