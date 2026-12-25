# RE-001 #18085 — Does a registered prefix hide #115 code?

- Cross-module denominator audit, with two action-wire controls. Base `064bf01124a451e757d67906794a225ac110e920`.
- Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Observation on this revision only. PR #18086 head `399ff6999aec36fc870f28ad6f638004efd434c3` reviewed as text. No PR code or target execution.

## Reproduce

Run from the base repository root with this subfolder present, Python 3.12.3, Capstone 5.0.7, assertions enabled. Both scripts read local files only.

```sh
d=research/work-items/RE-001-node115-component-denominators/i18085-prefix-audit
set -o pipefail
for name in census cut; do
    PYTHONPATH=tools python3 "$d/$name.py" | diff -u "$d/$name.log" -
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Inputs include research/byte-windows.json (941154ddc9d1b8b70e388c02dd6cb78eb931557d025f080f278e6e89ef674847) with shards and research/catalogue/byte-coverage.json (0ddb7262d3f9b65c19e142feea38f17bfb2063751fca310ef510ca2fb2753fe5). Replay at the recorded base because these inputs change.

## Evidence

The census decodes .eh_frame, checks indexed records, and joins the same inventory families, replacements and ownership exclusions used by module_code. Duplicate rows collapse by component and half-open range. Every one of 25,908 component intervals (24,832 distinct VA ranges) matches an FDE exactly. For both views the script verifies every included target body hash from ELF bytes (.text VA minus 0x1000), checks disjointness, and excludes extent-mismatch candidates. This tests target geometry independently of source qualification.

| View | Exact eligible intervals | No overlap | Exact FDE starts out of 135,313 | Partial or crossing |
| --- | ---: | ---: | ---: | ---: |
| Generated | 24,042 | 1,866 | 130,779 | 0 |
| Registry | 24,124 | 1,784 | 131,204 | 0 |

There are 18 additional windows outside the FDE join in each view. No inference about their function boundaries. The two views differ by 440 registry-only and 15 generated-only (ID, start, end) tuples. Do not treat the registry projection as accepted coverage.

## Implementation and comparison

cut.log records complete bytes and disassembly at [0x2888ab0,0x2888ad2) and [0x445c3e0,0x445c402). The six-byte cut ends after the length test. Both successors (+6 and +17) are in the omitted 28 bytes. On length four the fallthrough compares the four bytes of "time", returning zero on equality. Either mismatch reaches +17 and jumps via +29 to another FDE. The two VAs come from the ScheduleCancelAction registrations. The visitor name is source attribution.

With each actual 34-byte interval supplied alone, main counts 34. In-memory prefix substitution counts only six, while the complementary suffix leaves six uncovered. A 35-byte same-start probe passes, a one-byte right overrun starting at +6 fails, and a left-crossing probe fails at the preceding adjacent inventory row. These probes intentionally bypass registry validation. No partial match is proposed. No source build, masks, helper identity or acceptance gate claimed here.

## Results and limitations

The synthetic defect reproduces at real branch boundaries. Its observed denominator impact on both snapshots is zero bytes. Hold the tooling change until a legitimate partial registration needs it. The issue does not justify splitting these bodies. Next check the linked data and tail destinations lost by that hypothetical cut.

Offline checks on the base passed make doctor, make reproduce and 12 tests in tests.test_catalogue_inventory_packets. make catalogue-check failed at tools/byte_progress.py:390 with "Comparison evidence must be hash-pinned" before module_code. census.log identifies both affected entries. No shared files changed.

## Follow-up — linked references beyond the cut

Base `0baceb816959f532781166554d11f07c4201d9ce`, same node digest and tools. From the repository root with d set as above, run `PYTHONPATH=tools python3 "$d/links.py" | diff -u "$d/links.log" -` with pipefail. The earlier base's make verify passed signatures and imports then failed packet verification on a digest mismatch for src/node115-frame-stream/src/lib.rs. No attempt to repin unrelated evidence.

The visitor-only prefix preserves the length decision but loses both error-path references. links.log replays the existing RE-010-alt-action-deserializers compiled Rust body (comparison.json sources[1796], bodies.bin offset 1291343) against each full FDE. Both have 27/34 bytes raw equal, including 6/6 in the prefix and 21/28 after it. Excluding PC32 [20,24) and PLT32 [30,34) leaves 26/26 equal per body. No new build or comparison credit.

| Visitor VA | RIP-relative descriptor | Tail FDE | Downstream direct call |
| --- | --- | --- | --- |
| 0x2888ab0 | 0x643ff18 | [0x2cf1270,0x2cf12fb) | 0x2e31fb0 |
| 0x445c3e0 | 0x648b1a8 | [0x45a8ef0,0x45a8f7b) | 0x46f32c0 |

Both descriptors have length four and an R_X86_64_RELATIVE pointer to 0x459e8c, the same "time" bytes tested at visitor +6. On mismatch ECX is set to one. Each helper tests RCX at +14 and branches to +63, using the expected-list "unknown field" format at 0x443106. The zero-count arm instead uses the no-fields format at 0x444c91. These are direct static observations. The existing Rust source record refers to unknown_field. Both generated helper labels say unknown_variant. Recommend reviewing the two dependency candidate attributions against their linked literals before relying on those labels. The observed templates support unknown-field behavior on these edges. Original symbol identity, downstream formatter behavior, indirect targets and whole-ELF equivalence remain unresolved.

Low-bit flips at +5 (branch displacement) and +8 (literal) fail comparison. Flips at +20 and +30 remain mask-qualified but decode to a missing relocation slot and a non-entry VA respectively. The linked checks distinguish those corruptions. No new registrations or gate changes. Next question for the controller is whether the two dependency candidates used an equivalent instruction layout with distinct format data.
