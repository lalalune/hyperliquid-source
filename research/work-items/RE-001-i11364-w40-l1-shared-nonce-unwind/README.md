# RE-001 #11364 / #3929: l1-shared nonce admission unwind rebuild

One newly compared first-party l1-shared unwind record, bound to the complete
649-byte function at ELF VA `0x4228080..0x4228309`. Target: Linux x86-64 node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
No gate change, additional code-coverage credit, or whole-component claim.

## Result and observations

The target FDE is at VA/file offset `0xe8c318` (section offset `0x1e5440`),
with CIE at VA/file offset `0xca6ed8`. The fresh linked probe function is at
VA `0x1b1f0..0x1b479`, FDE `0xc960`, CIE `0xbad0` in the recorded build.
All addresses are ELF coordinates, without Ghidra rebasing.

| Comparison | Result |
| --- | --- |
| Full FDE, 76 bytes | 69 equal; differing offsets 4, 5, 6, 8, 9, 10, 11 |
| FDE with location fields normalized | 76/76 equal |
| CIE, 24 bytes | Raw equal |
| CFI program including padding, 59 bytes | Raw equal |
| Function extent | 649 bytes on both sides |
| Function body | 642 raw-equal bytes; 641/641 outside 8 call-field bytes |
| Exception metadata | Both have `zR`; no LSDA or personality field |
| `.eh_frame_hdr` | Each function resolves to its own measured FDE |

FDE normalization zeros precisely `[4,8)` (CIE backward reference) and
`[8,12)` (PC-relative initial location). Range, augmentation, record length,
CFI instructions and padding remain unmasked. The differences are address-layout
fields, not differences in the call-frame program. There is no LSDA comparison
credit: neither selected FDE declares one.

`readelf.txt` independently decodes the records: CFA reaches offset 112 after
the prologue, saves rbx/r12/r13/r14/r15/rbp, restores offsets along the epilogue,
and reestablishes offset 112 on the subsequent path. `measurements.json` retains
complete raw FDE/CIE/body hex, precise file offsets, symbols, hashes, field
masks, raw differing-byte offsets and header rows. It is the machine-readable
result, with denominator **one** first-party function and one FDE.

Body binding uses the existing independently authored MIT Rust nonce probe,
not machine-code transplantation. Both decoded E8 calls are checked: body
opcode offsets 403 and 582 reach target `0x4551530` and `0x450c430`, with
corresponding compiled binary-search and try-fold symbols. Only their four-byte
displacement fields at 404 and 583 are masked for the body comparison. No
relocation-table provenance is claimed for these linked instruction operands.
Other components and the callees' unwind records are not compared here.

## Sources and overlap

Source checkout `ac4f49f2aafac8f64ef7373a2e8b70de5a3a2434`; fetched main
`2f595b75da23335a110a9ba310425353710f28f2`. The probe source and all three
vendored dependency trees are unchanged between these revisions.
`provenance.json` records that check and the latest-main registry window
`node115-i3914-l1-shared-nonce-check-4228080`, allocated to l1-shared.
Existing nonce-check identity evidence compares bodies/FDE extents, not raw
unwind records. Focused address searches found no earlier compiled unwind
comparison; this is not an exhaustive global registry census. Seed candidates
are empty. No existing packet or registry was edited.

The original locked harness failed offline because registry `autocfg 1.5.2`
was unavailable. The only build adjustment is this packet's harness manifest,
which points to the same existing Rust source and patches num-traits 0.2.19
and autocfg 1.5.2 to repository vendors. Versions and the ThinLTO/16-CGU/
overflow-check profile are preserved. A real offline-generated lockfile is
included. Dependency files and probe source are individually hashed in the
measurements. This resolves a concrete build blocker; it is not a recovered
original Cargo graph. Original type names and nonce semantics retain the
limitations of `RE-010-node115-nonce-check-identity`.

## Replay and validation

From repository root, Linux x86-64, with rustc 1.95.0 and pyelftools 0.33:

```sh
python3 research/work-items/RE-001-i11364-w40-l1-shared-nonce-unwind/replay.py
```

The default always builds fresh, offline and locked, with two jobs in a temporary
directory inside this packet, then deletes that temporary output. It does not
execute either ELF. Exact commands, compiler/LLVM/Cargo/Python/binutils versions
and flags are recorded in `measurements.json`. `--write` regenerates measurements.
Default replay checks target records, source hashes, normalized body/FDE and raw
CIE/CFI against the retained result. Link addresses, ELF hashes and Rust symbol
hash suffixes can change with checkout path; replay does not require those to
remain identical. Every fresh body still has to bind to the target.

Two fresh temporary-directory builds passed. Eight controls reject changed
range, CFI, record length, CIE, body opcode, missing call mask, wrong function
start and wrong target digest. `validation.txt` retains outcomes. `make doctor`
and `make verify` passed; doctor reports Ghidra unavailable, which is not needed
for this static parser/binutils task. Full suite and catalogue are coordinator
owned. No inventory/literal analysis was changed or interpreted, so
`make reproduce` was not invoked.

## Limits and next question

This proves equality of a selected rebuild's call-frame description, not actual
runtime unwinding, original compiler-flag identity, imported helpers, vtables,
data, whole-ELF identity or a complete node. Raw FDE equality is false. No
captured program, service, signing, chain action or external message was run.
Next: compare the adjacent l1-shared admission wrapper's cleanup metadata with
its own independently rebuilt body, preserving any LSDA mismatch.
