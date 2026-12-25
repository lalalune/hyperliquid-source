# RE-005 #3907 · Which u64 failure reaches the ClientBlocksError caller?

Serialization on Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source/reference base cf264f64531dbaabd3f619d9df3a716bc20e3bac.

## Reproduce

Run in Bash at repository root with Python 3.12.3, Capstone 5.0.7,
Cargo and rustc 1.95.0. The sibling rpc-pair-stores module supplies
the static machine and complete body comparison. Only rebuilt Rust runs
natively. The captured ELF stays data.

    set -eu
    d=research/work-items/RE-005-node115-serialization-behavior-emulation/rpc-pair-failures
    bash "$d/build.sh"
    python3 -B "$d/check.py" work/i3907/failure-{a,b}/probe >work/i3907/failures.log
    cmp "$d/offline.log" work/i3907/failures.log
    (cd "$d" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: Previous success traces left both scalar failure exits
unchecked. For wire 00 01 followed by index 1, 5 or 6 the Rust probe
compares src/bincode-fork from the response entry with
src/node115-client-blocks-error from the index (prior charge plus 8).
It checks both readers agree on the remaining slice, charge and active
error fields before comparing with static replay from ELF VA 0x5aac7c0.

Each of six comparisons against 18 branches on failure to 0x5aacbcf.
The parent stores tag 5 and forwards the active decode error at +8.
First-field failures stop before the second call. Second-field failures
retain the first read's consumption. Limit refusal retains the new
charge at 0x5821268 except when overflow takes 0x582125e first.

The initial hypothesis that invalid markers always report expected
type 3 failed on 000101fe5555555555555555 with limit 20 and prior 0.
At nine or more remaining bytes 0x5821308 and 0x5821320 pass 2 to
0x5822700 via RELATIVE slot 0x64e7f78 and retain the marker. Short
paths at 0x58226cf and 0x58226e7 pass 3 and consume it. Both Rust
implementations already preserve this distinction through both fields.

Runtime logs: offline.log lists limit, prior, wire hex, bytes left,
charge, error tag and either additional count (0), expected and found
(3), or no detail (2). It includes visited instructions, dispatch data,
slot destinations and six complete FDE bounds and source hashes.
All 2,217 bytes match existing placed Rust without masks.

Test results: Two identical locked release probes each match 828/828
cases. Three indices times three prefixes (no first value, fa or a
nine-byte value) times 23 tails times four budgets cover empty input,
every short fb/fc/fd payload, fe/ff at lengths 1/8/9/17, exact and
insufficient budgets, exact maximum and overflow. Six independent
in-memory changes accepting EOF as success cause extra calls and charges
or a false successful response. All were detected.

No new window or gate requested. Inactive bytes, other response arms,
independent placement of data and whole-ELF identity remain open.
Next trace the successful ClientBlocks vector length and reservation
failures at the same parent.
