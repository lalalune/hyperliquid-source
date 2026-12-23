# RE-007 #3916 · risk · margin-mode identifier errors and Result callers

Linux x86-64 node #115 ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial reference revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Only src/node115-margin-mode-identifier/src/lib.rs and this packet change.
The single library unit uses std only. Its numeric, exact-name, lossy byte
and ownership paths stay intact. Which static argument belongs to an
unsupported identifier tag, and can disjoint evidence place the two
registered Result visitors?

## Observations and change

The previous Rust Other arm reused the unknown-name list for both InvalidType
fields (error and event). The old tag 2 test encoded that mistake. The
earlier RE-007-margin-mode-identifier-115/callees.tsv already distinguished
the addresses. Here the verifier follows the default branch and resolves
the fourth word of each descriptor through ELF R_X86_64_RELATIVE to a
25-byte function loading 18 bytes at 0x7b9a40, “variant identifier”.
The names list instead resolves to three pointer/length pairs.
The new identifier_expected selector preserves the public pool field
and supplies the observed metadata address. No native pointers are used.

| Tagged / Result reader | Invalid type | Unknown name | Formatter |
|---|---|---|---|
| 1fa4630 / 1fac540 | 6429d28 | 643e188 | 292cfb0 |
| 3945390 / 394a4e0 | 6470fb8 | 6475de0 | 3c4d190 |
| 567f110 / — | 64af090 | 64b7d28 | 5a2eed0 |

The unsigned decrement and above-14 branch send tags 0 and 16..21 to
the default. Signed table cells send 2, 3 and 5..11 there too. The
default passes the descriptor in RCX (tagged) or RDX (Result).
offline.log includes the instructions and bytes. The Rust regression
checks 48 family/tag combinations with absent paired value and three
case-damaged names. The existing present-value check still requires
DropValue. before.log records the failing new test before the fix
(cargo command below with filter invalid_type_expects). The earlier
Python model applies fix_it_pool separately.

## Independent placement candidates for the coordinator

The action-wire catalogue rows node115-i3912-direct-de-w2-2865570 and
node115-i3912-direct-de-w2-3bcd570 each have 28 raw differences.
Use RE-010-i3912-direct-action-decoders-wave2/records.json source 16 and
bodies.bin at 5973 (Rust MarginMode visit_enum, 326 bytes, full hex in
offline.log). This reuses the archived object extraction and ELF relocation
records. The changed semantic Rust crate is tested separately.

* Use the two 495-byte tagged siblings 0x28651b0 and 0x3bcd6c0.
  Each calls its tagged reader, repeats a drop target three times, and
  loads the same descriptor three times. Its formatter loads “unit”.
* Of the two authenticated 873-byte readers only one per sibling shares
  that drop target. Its default call identifies the invalid_type target.
  The three drop calls, variant_seed and invalid_type account for five
  PLT32 fields. The unit descriptor accounts for one PC32 field.
* For the other PC32 field, search aligned .rodata cells for a unique
  four-entry relative table reaching the source offsets 44,200,121,187
  from each visitor start. This yields 0x5f801c and 0x7b1ebc.
* Compare each predicted signed S+A-P directly to its target field.
  A is -4 throughout. No masks, machine-code writes or operand fitting.
  Every other byte agrees. Raw 596/652, placed 652/652 across 14 fields.
  No new coverage or registry edits. Helper FDEs and hashes are logged.

Interpreting these as serde Expected vtables, Content drops and visitor
roles relies on call shape, formatter data and archived Rust symbols.
Placement is conditional on those family assignments and the registered
starts. No fresh build of the action crate, global layout, helper body
identity, full error formatting, unwind equivalence or runtime claim.
The verifier checks FDE start/range fields via the index, complete linear
decoding, direct jump boundaries and selected indirect switches. The next
step is to verify the tagged visitors' separate error-return paths.

## Replay from repository root

Use the existing work/index/node-115-fde.tsv. Versions are in offline.log.
Only independent Rust tests execute. The verifier checks the digest first,
rejects a redirected tag-2 table cell and a name list used as metadata,
then rejects a swapped descriptor and a damaged reader call per visitor.

```sh
make doctor
make verify
P=research/work-items/RE-007-node115-part-risk-09-proof
S=src/node115-margin-mode-identifier
cargo +1.95.0 fmt --manifest-path $S/Cargo.toml -- --check
cargo +1.95.0 test --offline --locked -j2 --manifest-path $S/Cargo.toml --target-dir work/r09target
python3 $P/verify.py >work/r09check
cmp work/r09check $P/offline.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Separate existing check, `python3 -m unittest discover -s tests -p test_re007_margin_identifier_115.py`,
had 32 passes and two errors (existing-errors.log). Lines 138 and 159
pass value=1 for noninteger arms, rejected at tools/re007_margin_identifier_115.py:860
before comparison. These unchanged Python files use no Rust code.
Boat reported a missing Git ancestor during automatic fast-forward.
Boat then synced to the tested base with unchanged source and reference packets,
668936e31c520e6c4940a0b963c5bbdc6ecee29a. Integration,
public PR checks and the full suite remain with the coordinator.

make doctor passed. make verify passed on the initial revision. A later
run timed out during packet verification. On the synced base make verify
failed in verify_packets.py on the unrelated RE-001-node115-lu-bintableinit-caller-6sites
manifest. The committed entry for tools/node115_lu_bintableinit_caller_6sites.py
expects bfb3bc890a24bd06d79428e8c9e59932b82b356c9e1f590bee28e951868a9079.
git show HEAD:tools/node115_lu_bintableinit_caller_6sites.py | sha256sum
returned b2a273547e6a1739ebb1b4c769e2949aa52645d870e5741fbba64841d4e11c92.
This packet passed the isolated checksum and replay checks on that base.
