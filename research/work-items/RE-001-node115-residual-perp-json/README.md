# RE-001 #3929 — PerpDex array reader at 0x38b0f10

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 6c7e8e3fb0. The snapshot-3 residual row has empty attribution.
One complete FDE qualifies for dependency vendored-crates under foundation.
No first-party or acceptance gate change.

## Reproduce

From the checkout root with rustc 1.95.0, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and the locked dependencies in the offline Cargo cache:

```sh
p=research/work-items/RE-001-node115-residual-perp-json
(cd "$p" && sha256sum -c MANIFEST.sha256)
root=$(mktemp -d work/perp-json.XXXXXXXX)
bash "$p/build.sh" "$root"
python3 "$p/check.py" "$root"
objdump -d -Mintel --start-address=0x3fc7310 --stop-address=0x3fc75d6 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x38b0f10 --stop-address=0x38b113d artifacts/node/115/hl-node
```

The script uses the MIT RE-008-alt-state-type-decoders state harness and
its locked profile. Only a temporary copy's exercise function changes,
instantiating serde_json::from_str for Vec of trackers::PerpDex. Cargo
builds the library offline with four jobs. Two ThinLTO builds use the
residual-perp-visitor probe, the same library and jem_abi, 16 codegen
units, checked overflow and opt-level 3. The checker reads saved objects.
Neither the probe nor the node runs. Add --register to the checker only
when regenerating the raw body, comparison and vendored-crates-06 entry.

## Observations

The call at ELF VA 0x3fc73d2 (e8 39 9b 8e ff) in 0x3fc7310..0x3fc75d6
reaches 0x38b0f10..0x38b113d (file offset 0x38aff10). The loop checks
0x3f4cb30, already compared as serde_json SeqAccess has_next_element.
The two LEAs at 0x38b0fc3 and 0x38b0fca supply the seven bytes PerpDex
at 0x7c89bb and the four-entry table at 0x6483dc8 to 0x4042ae0. Following
the R_X86_64_RELATIVE slots and the independent object's R_X86_64_64
records yields the same bytes and lengths for books, funding_tracker,
twap_tracker and perp_to_annotation in order. The decoder result is
checked against 0x8000000000000000. The success path copies 496 bytes
plus two words, grows via 0x64e60c8 when full and appends 512 bytes via
memcpy at 0x38b0f84. Both indirect copies use r15 from 0x64df508.

## Comparison and limits

The compiled symbol identifies serde_core 1.0.229 VecVisitor::visit_seq
specialized for serde_json SeqAccess over StrRead. The name table and
stride strongly support the PerpDex layout used here. The table alone
cannot establish nested types, defaults or all error behavior.

The two post-LTO objects agree on the complete 557-byte STT_FUNC and
comparison record. 495 bytes agree raw. All 489 bytes outside 17 four-byte
PC-relative relocation fields agree. Each operand must resolve to the
recorded address or slot. The checker rejects a truncated extent and each
single low-bit flip across all 557 positions, including the displacements.
comparison.json contains the symbols, offsets, addends, raw hashes, slot
targets, field table and unwind records. The CFI including padding agrees
after separating the CIE, code and LSDA references. The 68-byte exception
table agrees at 0x2cf86c.

The adjacent controls use the actual referenced symbol names, including
ThinLTO suffixes. None matches raw. Source and target lengths in bytes:

| Edge | Source | Target |
| --- | ---: | ---: |
| sequence caller 0x3fc7310 | 646 | 710 |
| struct decoder 0x4042ae0 | 8583 | 8695 |
| element drop 0x3d90a50 | 381 | 381 |
| cleanup drop 0x38f9d40 | 381 | 269 |
| vector drop 0x38fd4e0 | 191 | 191 |

No adjacent bytes are registered here. Equal lengths alone leave the two
drop comparisons open in this build. The cleanup clone has a different
extent even though both compiled names reference PerpDex. Imported
memcpy, allocator, panic and unwinder implementations, whole-program
relocation and unwind placement, and any external vtable references remain
outside the comparison. Next compare the struct decoder's field readers
and cleanup inlining to locate its 112-byte size difference.
