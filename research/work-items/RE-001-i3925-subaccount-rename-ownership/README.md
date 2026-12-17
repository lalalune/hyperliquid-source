# RE-001 and RE-007 · #3925 subaccount rename ownership

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `51380396669285a5593aaed6525116922d3c9dec`, MIT. Static analysis only.

## Question

Which allocation survives a successful action 31 rename, a rejection or an
unwind? The [earlier narrowing](../RE-001-i3925-vaults-subaccount-modify-narrow/README.md)
identified two cleanup pads. This packet interprets their instructions and
compares normal results with the independent Rust implementation in
`src/vaults/src/sub_account.rs`. The caller's wire format is out of scope.

## Observations

ELF VA 0x2c03e05 calls through 0x64e6a58 into the 640-byte FDE
[0x366b0d0, 0x366b350). The verifier authenticates the image, checks all
seven calls in this FDE and decodes the exception table. It follows
0x366b350 and the empty and singleton paths in 0x4716880 and 0x4717a10.
A singleton compares all 20 key bytes at entry+32. The vector starts at
entry+0. Its child records advance by 64 bytes.

At 0x366b2e9 the selected record's first word controls a sized release
through 0x64df4a0. The stores at 0x366b2fe, 0x366b302 and 0x366b306
replace the first 24 bytes with the incoming capacity, pointer and length.
Giving the old and new strings different spare capacities distinguishes a
move from a copy or a free by length. A duplicated child key in a synthetic
vector changes only the first matching row. This does not imply the tracker
can create duplicate keys. On validation or membership failure, all rows
retain their original bytes and the nonempty incoming allocation is released.

The verifier redirects control at the two protected calls into their
LSDA-selected pads with a synthetic exception in RAX. The lookup pad
0x366b329 skips an absent label. The validation pad 0x366b324 bypasses that
test. Both skip zero capacity and otherwise release the input exactly once
before forwarding the exception to the resume PLT. See [offline.log](offline.log)
for the four cases, twelve in-memory corruption controls and the 13 of 157
rename instructions outside this trace set. The late overlength branch
cannot be reached with an unchanged label that passed validation.

## Implementation and replay

`modify_sub_account` now accepts owned and borrowed labels via Cow. Owned
input moves on success. Existing borrowed callers still copy on success.
The old borrowed implementation returned a capacity of 5 for the 16-capacity
input in last-2. The new Rust test checks allocation identity, capacity,
unchanged rows and result tags over 74 interpreted cases. The absent label
uses the existing membership function. TSV columns are case, comma-separated
child addresses (dash for absent master), label (dash for absent), hex tag
and changed row (-1 for none). Empty strings and empty vectors are distinct
from absence.

From the repository root with Python 3.12, GNU readelf and Rust 1.95.0:

```sh
p=research/work-items/RE-001-i3925-subaccount-rename-ownership
python3 -Bu "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/vaults/Cargo.toml
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier builds the release test twice with fresh target directories.
Use --write only to regenerate the TSV. The log trims local paths and
process-specific addresses. No captured program runs. Python lowercase,
byte comparison, sized free and resume are modeled boundaries. Multi-master
hashing, actual exception delivery, allocator internals and complete Unicode
equivalence remain open. No Rust byte match, normalization, window or gate
credit. The next comparison needs two distinct missing-account blocks and
both cleanup pads in one rebuild of 0x366b0d0.
