# RE-001 #3929 ABCI checkpoint removals at 0x3c27a20 and 0x3c27ba0

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, ends exclusive. Static analysis only.
Reference tree fbdd8dc83d536dbe299ba3ef8c869e163f369704.
The [ABCI mapping](../RE-009-node115-abci-mapped-inventory/README.md)
names both entries. The [account preimage](../RE-011-node115-account-checkpoint-remove/README.md)
and [lane arithmetic](../RE-009-node115-lthash-homomorphic-and-hardfork-version/README.md)
describe successful removals. This probe also covers the missing and error branches.

## Evidence

| Family | .text FDE | Direct incoming calls by caller FDE |
|---|---|---|
| Slot | 0x3c27a20..0x3c27b98 | 0x38c3240 at 0x38c364d, 0x434d2c0 at 0x434d749, 0x434d7e5 and 0x434d875 |
| Account | 0x3c27ba0..0x3c27d08 | 0x38c2a40 at 0x38c2d1b, 0x38c3240 at 0x38c34f9, 0x434d2c0 at 0x434d713 |

Both entries copy the key (56 or 20 bytes) and call a reader at table
offset +32. The zero tag returns false without deleting. Tag 1 uses the
original key and the payload at +8 to produce a vector. The counters
at +0x8f8 and +0x900 saturate toward zero on subtracting one and the
vector length respectively. Expansion consumes the vector. A loop
subtracts eight big-endian 16-bit lanes per iteration at +0xf8,
wrapping each lane independently, until 1024 lanes are processed.
The two loop heads are 0x3c27b10 and 0x3c27c80.

Tag 2 bypasses both counter updates and expansion. Error subtag 2
calls through the first word of a dispatch table at 0x3c27b94 or
0x3c27d04. A nonempty allocation on the higher-tag path is freed
through slot 0x64df4a0, relocated to 0x635de30. On normal return
from cleanup the error path joins the successful path for deletion
and returns true. This boolean alone cannot establish a persistent write.

| Helper | Slot | Account | Separate evidence at reference tree |
|---|---|---|---|
| Lookup | 0x3d48700 | 0x3d48970 | [EVM table reads](../RE-015-node115-evm-db-table-reads/README.md) |
| Key | 0x3d47d20 | 0x3d48020 | [EVM helpers](../RE-015-node115-evm-db-table-helpers/README.md) |
| Decode | 0x3d48180 | 0x3d48330 | Same EVM helpers |
| Preimage | 0x3c29370 | 0x3c29090 | [Storage comparisons](../RE-009-i3910-storage-relocations-wave2/README.md) |
| Expansion | 0x36c6100 | 0x36c6100 | [Separate placement](../RE-002-node115-dep-vendored-crates-blake3-proof/README.md) |
| Delete | 0x3d4c6a0 | 0x3d4c310 | [Slot comparison and historical account mismatch](../RE-009-node115-db-table-delete/README.md) |

## Reproduce

From repository root on Linux with rustc and Cargo 1.95.0, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. Use the existing RE-009 probe's
Cargo.lock, SHA-256 a42ec9c8a34f24be0cca6078b48891089e2c37248750091c17683cc2b1bf4429.

```sh
d=research/work-items/RE-001-node115-checkpoint-removals
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-009-node115-abci-rmp-u64-serialize-field/probe/Cargo.toml
python3 -B "$d/census.py" > work/remove.log
diff -u "$d/offline.log" work/remove.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

[remove.rs](remove.rs) uses the probe's anyhow 1.0.86 and
tikv-jemallocator 0.6.0 libraries. The independently written Rust
uses opaque key, payload and table layouts. Failure tags model
observed drop behavior. Original Rust types remain uncertain.
[census.py](census.py) builds twice with edition 2021, opt-level 3,
ThinLTO, overflow checks, one CGU, save-temps and crate type cdylib.
It compares post-LTO object symbols before linking. No library is
loaded. The helper declarations remain external. Each local call
adapter must be a single tail jump with a relocation to the expected
external symbol. These adapters have no credited bytes. The probes
establish the caller bodies only.

| Function | Raw equal | Fixed equal | Relocation fields |
|---|---:|---:|---:|
| Slot | 360/376 | 356/356 | 5 |
| Account | 344/360 | 340/340 | 5 |

[bodies.bin](bodies.bin) preserves both compiled bodies.
[census.json](census.json) includes the target bytes, hashes, offsets,
caller sites and CFI. Only four-byte PLT32 and GOTPCREL fields with
addend -4 are masked. Every destination is checked separately, including
the allocator slot. The register-indirect dispatch stays unmasked.
Both CIEs agree. Beyond the CIE pointer and initial PC fields, the
account FDE agrees exactly. The slot object has four more trailing
DW_CFA_nop bytes and its length word differs (64 versus 60). Both
records are retained. No LSDA is attached to either target FDE.

[Offline controls](offline.log) reject a bit change at each byte, a
one-byte truncation and a one-byte extension. Switching the error
binding to a wildcard changes the compiled lengths to 403 and 389.
Count two distinct relocation-qualified ABCI entries, with shared
expansion counted separately once. See the [candidate inventory](../RE-001-node115-error-object-tables/README.md).
No gate change. Dynamic error recipients, helper integration, the
original link and database persistence remain open. The
[account delete comparison](../RE-001-node115-account-table-delete/README.md)
adds one separate storage member.
