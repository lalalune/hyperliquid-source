# RE-001 · Scheduled launch integration for #3906

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [source](../../../../src/node115-base/src/scheduled.rs) and the original
[comparison](../README.md) come from commit
`224d1a3020521d27d75dfd5ea79575ed3e97e55c` in #11149. They were unchanged
at `aa3f809232a9bc21b84802f8733004e7b913e34c`. Integration adds an export
to the existing base crate and keeps newer components and tests on main.

The [Linux replay](linux.log) combined the two original source paths
with the blocking and registration probes and tools from
`128c835e710944c49e3994d1874222be8bc056ec`. The log replaces the private
scratch directory with `<build>`. With dependencies cached, repeat the
[original build](../README.md#replay) and compare both outputs without
`--save`. Rust 1.95.0 on x86-64 Linux reproduced all 16 compiler bodies and
records, including the four unequal extents listed separately. All five
standalone tests passed. The combined base crate at
`915642e096846e6e41e6891b1e8e2e335051412e` plus this change passed 166
tests on macOS arm64 using the locked offline command in the same section.

A separate [static check](independent.log) decoded the target using GNU
readelf and objdump. [All 166 fields](fields.tsv) resolve to the recorded
destinations. The results preserve the four stronger main comparisons.

| Existing address | Matching bytes on main | Matching bytes in this probe |
| --- | ---: | ---: |
| 0x15dacd0 | 97 | 89 |
| 0x15df2a0 | 126 | 102 |
| 0x15e00c0 | 114 | 90 |
| 0x15ddc80 | 96 | 76 |

Twelve disjoint windows qualify for 2,457 additional compared bytes, of which 1,726 belong
to foundation and 731 to dependencies. 1,915 bytes agree raw. All 1,877
bytes outside 145 relocation fields agree. Task payload implementations,
the worker handoff and transitive identity remain open. No captured
executable ran and no acceptance gate changed.
