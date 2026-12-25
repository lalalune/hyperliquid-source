# RE-011 #3918 storage UTF-8 diagnostic callback identity

EVM adapter, shared Rust formatting code. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base 74c6b08819020b72406e37186e4c142dbff4c3eb.
Only independent builds on synthetic bytes executed. Static linked ELF VAs.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and Rust 1.95.0 run

```sh
mkdir -p work/i3918
u=research/work-items/RE-001-node115-storage-value-decode/string-utf8-identity
python3 "$u/replay.py" >work/i3918/utf8-result
diff -u "$u/comparison.txt" work/i3918/utf8-result
rustfmt +1.95.0 --edition 2021 --check work/i3918/utf8/string_result.rs
sha256sum artifacts/node/115/hl-node
```

## Evidence

Change types: non-ui
Test results: [offline comparison](comparison.txt) reproduced exactly twice.
Proof of change: [build variant and relocation checks](replay.py).
Runtime logs: [two synthetic runs and controls](comparison.txt).

The replay first authenticates the [frame](../string-frame/README.md)
and earlier visitor logs, including the 130-byte negative result.
It generates a variant of src/node115-storage-value-decode/examples/string_result.rs
under work/i3918/utf8. The exact Rust diff and hashes are in the comparison.
This keeps the earlier example and its reproducible negative result intact.
No new dependencies, lockfile changes or captured execution.

## Observations

Reader 0x31525e5 stores tag 7. Table 0x944260 selects 0x5c3ef0f.
The lea at 0x5c3ef1f points to 0x5c3ed40, FDE 0xfdd5d4 ending at
0x5c3edc9 exclusive. The target loads the writer fields separately on
each branch. The original 130-byte object loaded them before the branch.
The new object has an incoming PC32 reference at string_payload +0xc0.

## Implementation and comparison

The independent variant inlines Encoding::fmt and uses u64 for the index,
lossless on x86-64. Widening alone still yields 130 bytes. Inlining alone
yields 137 but references usize Display twice. That fails the exact u64
symbol requirement. The chosen types and attributes are reconstruction
choices. They do not establish the original source spelling.

Two rustc +1.95.0 --edition=2021 -O PIE object builds were identical.
114/137 bytes agree raw. Applying S + A - P with addend -4 to five
GOTPCREL references (three distinct slots) and two PC32 literal
references gives 137/137. No masks. The replay compares both complete
format descriptors at 0x4410b7 and 0x43ac68 and follows the slots to
the existing core placements for u8 Display, u64 Display and fmt::write.
Their complete 149, 266 and 448 bytes agree respectively. Every single
offset bit control and each of five shifted destinations broke equality.
The rebuilt frame adapter using this variant preserved all 2,601 outputs
at opt-level 0 and 3, including the unsupported-marker controls.

## Results and limitations

Supplement existing node115-integrated-node-5c3ed40 with this storage
caller and source evidence. No extra denominator, registration or gate.
The comparison ends at immediate callees and data. It excludes transitive
dependencies, original compilation settings, equivalent unwind metadata,
the complete tag dispatcher and whole ELF. Next compare the enclosing
tag-7 dispatch path including its argument layout and writer call.
