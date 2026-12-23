# RE-005 #3907 · How does an Allowed list stop on writer failure?

Serialization, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 7f21f18d2f99514a8d8d5c84635931ecb883bada.
Scope is the Allowed arm of src/bincode-fork/src/error.rs and its nested
decimal list. The parent packet checks error names with field hooks. It
does not compare this nested sequence or the first rejected write.

## Reproduce

From the repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0. Only the local Rust sink executes natively. The existing
offline interpreter reads the authenticated ELF as data.

    p=research/work-items/RE-005-node115-serialization-behavior-emulation/allowed-list-writes
    mkdir -p work/i3907
    for n in probe probe2; do
        rustc --edition 2024 -O "$p/probe.rs" -o "work/i3907/$n"
        python3 -B "$p/replay.py" "work/i3907/$n" > "work/i3907/$n.log"
        cmp "$p/offline.log" "work/i3907/$n.log"
    done
    cmp work/i3907/probe work/i3907/probe2
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Test results: Two standalone builds of the probe including the existing
Rust module agreed (executable SHA-256
b7ccd4f2e94c706d6bfe4118dc1d0775d900bec9a65e1aa117e7efd3924bdabe).
No external crates or Cargo graph. Both runs matched 162/162 traces,
including 142/142 failures and ten one-past-last negative controls.

Proof of change: The parent comparison now has a separate differential
for empty, zero, maximum u32, decimal width transitions and repeated
unsorted values. Each compact and alternate trace is replayed with
failure at every sink call. The rejected call is included, the return
byte is one, and no further delimiter or indentation is attempted.
Changing the seven-byte name length at 0x1609130 and the alternate mask
at 0x160914a independently in interpreter memory broke trace equality.

Runtime logs: [offline.log](offline.log) records inputs (mode, one-based
failure index or zero, values), target and Rust results (status and
comma-separated hex writes), then FDE hashes, visited instruction counts,
raw instructions and corruptions. No normalization.

## Implementation and comparison

All coordinates are ELF VAs. The interpreter derives complete bounds
from .eh_frame. At 0x1609100..0x1609301 RDI points to a reference.
The first word of the referent is tested for zero. In the nonzero arm
0x1609173 and 0x160929d pass its address by reference to
0x1609640..0x1609842. Loads at 0x1609654 and 0x1609657 consume a
pointer and length. Even an empty list requires a nonzero pointer.
The null niche interpretation is inferred from these accesses.

The nested list calls 0x1608170..0x1608313 for decimal conversion.
RELATIVE slot 0x64dfa00 selects 0x167e9d0..0x167eec1, which calls
0x1686260..0x16862b4. Alternate mode sets bit 23 of the formatter
flags and installs table 0x64078f8. Its +24 slot resolves through
0x6407910 to 0x1686bd0..0x1686e46. Both levels of indentation run
through the actual adapter instructions. Only the final synthetic
writer method is hooked. See the diagnostic objects packet for the
prior table identification.

## Results and limitations

This adds behavior evidence only. No new byte window, registration,
Rust library change or gate. The interpreter covers the visited subset
of six functions, with default decimal formatting and synthetic slices.
It does not establish full ABI or all callers. Next compare the zero
arm with the actual DebugStruct field helper and both field vtables.
