# RE-007 #3916 typed tree calls from four nested walkers

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3085830cffcfe7bb6c73d55e7f4af0d5219b809a already registers the four
dependency bodies under foundation. The question here is whether the actual
Rust key and value types reproduce those specific callees and their diagnostic
data across both filtered and unfiltered walks. No new registration or gate.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, GNU binutils 2.42,
Python 3.12.3 and Capstone 5.0.7, use fresh output directories.

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/typed-tree
bash "$q/build.sh" work/i3916/typed1 | diff - "$q/results.txt"
bash "$q/build.sh" work/i3916/typed2 | diff - "$q/results.txt"
```

Only static object and target reads. The probe is linked but never run.
No added packages. The probe takes function addresses in order and the
comparison follows the resulting main relocations in the post-ThinLTO object.
The first two use native_filter::Value and Map from the assigned crate.
The third uses opaque 104-byte storage, an inferred layout witness only.

## Evidence

Change types: non-ui

Test results: Both builds give identical logs. Four complete FDE ranges
match after binding 14 PC32/GOTPCREL fields at target addresses. Zero
raw-equal, four relocation-qualified, zero unmatched helper bodies, 1,645
bytes. The distinct walker candidate remains unmatched at 1,009 versus
1,113 bytes and has separate child code. It earns no identity credit.

Runtime logs: results.txt includes source hashes, raw sections, target bytes,
all relocation records used, exclusive ELF VA bounds, decoded direct calls
and negative controls. Each displacement is destination minus field VA minus
four. No residual masks. Placements are observed bindings.

Proof of change: Linear decoding through the four exact walker FDEs finds
ten calls each at 0x5ab8240 and 0x5ab8bd0 and three each at 0x5acec10
and 0x5acf070. All 26 reach the matched set. Outer Address to child-map
iteration reaches 0x51356d0. The 88-byte value reaches 0x5139a50 and the
104-byte value reaches 0x5137810. Rebinding the latter at the former VA
leaves 24 differing byte positions despite equal extents.

Both panic sites per helper match the compiler's 24-byte Location records
at 0x64a3718 and 0x64a2068 including the dynamic relative pointer binding
to 0x43a956. Both reference the same navigate.rs bytes but swapping line
and column records fails equality. The shared slot 0x64df830 resolves to
0x1680c10. Its complete core Option unwrap failure body, 43-byte message
and outgoing slot 0x64df730 agree through the transfer to 0x1680e60.

## Limits

This binds type layouts to existing shared dependency code. Equivalent
types can yield identical bytes. Original generic names, caller identity,
unwind metadata and deeper panic behavior remain open. Next compare the
inlining boundary of active versus supplemental scans in Walk::next.
