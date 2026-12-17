# RE-001 #3925 · Error cleanup in Vault::max_distributable

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, static only. Source baseline `42a0081a45`.

## Observed call and result

[RE-007 batch 6](../RE-007-node115-vaults-identity-batch-6/README.md) left
the drop targets open. At 0x44acb13 the caller writes tag 176 to rsp+96.
The lea at 0x44acb20 passes that address to the call at 0x44acb25.
Its operand starts at 0x44acb26.

| Role | FDE start | Raw equal | Non-relocation equal | RELA |
| --- | --- | ---: | ---: | ---: |
| Shared error drop | 0x42320d0 | 788/842 | 778/778 | 16 |
| I/O error drop | 0x4232440 | 189/209 | 189/189 | 5 |
| Nested enum drop | 0x4233f10 | 210/226 | 210/210 | 4 |

Only the first is new. It is a rust-core dependency under foundation.
The other two extents already have registry entries. All three are independently
rebuilt together. No first-party vaults bytes or acceptance gates change.

## Why this copy differs

The control passes the I/O payload by value. In the target, at offsets
+299, +380 and +448, the destructor passes its address instead. Taking the
address of the I/O destructor in the same codegen unit keeps this calling
convention in the probe. Omitting that reference changes bytes 300, 301,
381, 382 and 449 outside the relocation fields. This is consistent with LLVM
argument promotion. The original source of that constraint remains unknown.

The error tags come from the MIT [RE-005 model](../RE-005-node115-error-drop-glue/gen.py).
The original filler produced a 96-byte type and failed the 112-byte layout
test. Here the non-dropping E0 filler has 13 u64 words instead of 11 to model
the batch 6 caller slot. Both sizes generated the same outer drop instructions.
These comparisons cannot establish E0's payload or the names and layouts of all
non-dropping variants. The Cargo manifest and lock use the vendored versions in
[RE-010](../RE-010-node115-error-drop-copies/README.md).

## Replay

From the repository root with Rust 1.95.0, GNU ar, Python 3, Capstone 5 and pyelftools

```sh
p=research/work-items/RE-001-i3925-vaults-error-drop
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$p/Cargo.toml"
python3 -B tools/vaults_registry_i3925.py --overlaps
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two clean release builds and a third control build use empty Cargo homes.
The verifier reuses RE-010 object and unwind readers. It stores original
compiler bytes, masking only four-byte RELA fields. PC32 references must
match all 225 table labels. PLT32 references bind the rebuilt nested symbols
to the exact FDEs above or the unwind PLT to its named GOT slot. GOTPCREL
references must reach the sdallocx slot. Each byte mutation must fail either
the comparison or the destination checks. The CIE comparison normalizes
the checked personality pointer, with exact CFI and LSDA bytes. The packet
does not reconstruct the complete shared error, link layout, or vault caller.

## Bounded accounting

`python3 -B "$p/closure.py"` decodes the 13 upper-half RE-007 vaults FDEs
(28,737 bytes), checks every extent against .eh_frame and counts unique
direct E8 destinations at or above 0x3800000 with their own .text FDE.
It tests exact registry extents only. The caller set and destination set
overlap and must not be added. It excludes indirect dispatch, PLT entries,
tail jumps and lower addresses. It cannot establish complete ownership.

In this snapshot 6 of the 13 callers (20,505 bytes) remain uncompared.
Including the two [iterator callees](../RE-001-i3925-vaults-deposit-iterator/README.md)
and this packet leaves two direct destinations without an aligned window,
the ledger credit helper 0x4472ea0 and the share update 0x44ad9e0. See
offline.log for caller sites. A registry entry alone does not establish
either a source match or a resolved callee.
