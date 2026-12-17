# RE-009 #3910 vector checkpoint scan cleanup

Storage, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 81c45f941588fdec48e4197db30a525e34ab986a. Static ELF VAs.

## Evidence

Change types: non-ui

Proof of change: The three mismatches in ../records.json each lack six
bytes. Replaying the ../delegated-cleanup two-codegen-unit variant of
the same Rust scan with ../diagnostic-construct/Cargo.lock gives these
complete compiler FUNC versus target FDE comparisons.

| Role | VA | Old | New and target |
| --- | --- | ---: | ---: |
| Constructor cleanup | 0x4230e90 | 84 | 90 |
| Whole allocation | 0x3f46c90 | 108 | 114 |
| Front only | 0x3f46d80 | 66 | 72 |

The missing directory, empty heights and no accepted rows paths in
0x4468e30 call 0x43030c0. Its constructor 0x4303220 calls the first
drop directly and installs the other two via slots 0 and 32 at
0x6484648. All three check +8 for 2 before calling 0x3f80af0 on +16.
The shared front releases the allocation without dropping the String.
The whole drop also frees the String at +64 when capacity at +56 is
nonzero. Constructor cleanup omits the outer allocation release.
The unwind paths preserve these differences.

Runtime logs: [offline.log](offline.log) records target and source hex,
symbols, graph, mutations and final JSON. Attribution is anyhow 1.0.86
(MIT OR Apache-2.0) and Rust drop glue. No captured or probe execution.

Test results: Two independent Rust 1.95.0 release ThinLTO builds agree.
From repository root with cached locked dependencies run

    set -o pipefail
    q=research/work-items/RE-009-node115-checkpoint-scan-errors/vector-cleanup
    bash "$q/replay.sh" | diff -u "$q/offline.log" -
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Three normalized only, zero raw and zero unmatched. All 220 unmasked
bytes agree. Fourteen four-byte PLT32 or GOTPCREL destinations checked,
including the allocator slot and unwind import. All 276 single-position
low-bit mutations rejected. No original flag recovery, independent link
placement, transitive equivalence or full gate claimed.

Controller candidates are the first two dependency windows. The front
is already registered under action-wire and shared across types.
Next compare the nested Error methods from this vector scan.
