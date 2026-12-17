# RE-006 #3915 book user snapshot before cancellation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `10aa9730e5fd722a8646da809ff6f2918bbe7ebd`. Component `orderbook`.
Both wrapper FDEs appear as bracket leads in the mapped inventory.
Can the two map representations be traversed without retaining a borrow
across a per-user cancellation?

## Evidence

All addresses are ELF VAs. The callers compute a 0x120-byte stride and
add the pointer at exchange +0x4650 or +0x3ae0. Each invokes the wrapper
and then a second operation with the same book index.

| Caller site | Complete sweep FDE | Following operation | Per-user call target | Removal |
|---|---|---|---|---|
| 0x5551eb4 | 0x58f8450..0x58f8614 | 0x5a17790 | 0x58f46b0 | 0x58e1400 |
| 0x5552e74 | 0x58f8620..0x58f87e4 | 0x5a16b10 | 0x58f40f0 | 0x58e1f40 |

At +0x1c each wrapper reads the word at book +0xe8. Negation overflow
selects the tree path. The other path constructs two spans using 0x70-byte
entries. The call at +0xfb materializes a Vec via 0x5b93830. That FDE
compares the iterator tag to 2 and calls 0x5135280 at +0x74 on the tree
path. At +0x130 each wrapper copies 16 bytes plus a dword per user and
calls with EDX=1 and R9D=14. The two callbacks reach the distinct removal
FDEs at +0x22d. Compare the [linked cancellation paths](../RE-006-i3915-linked-cancel-wrappers/README.md).
The names user, book and journal are layout and call-path inferences.

## Implementation and comparison

`book.rs` adapts the MIT SmallMap and iterator projections in
`RE-006-node115-orderbook-fde-rebuild/lib_jem.rs`. A first iterator
returning IDs by value had the right extent but a different stack layout
and call sites. Binding a copied iterator over borrowed keys before
collecting matches both bodies. The test callback clears the map on
the first visit to verify snapshot behavior even with wrapped input.
The value layout and context references are projections. The per-user
callback is an opaque unwind boundary.

Both previously unregistered FDEs reproduce with 436/452 raw equal bytes,
432/432 equal non-relocation bytes and five verified RELA fields each.
`bodies.bin` contains one unmodified compiler section. `records.json`
retains both raw comparisons, actual RELA records and ordered destinations.
Only the four-byte displacement fields are excluded from the non-relocation
comparison. Direct calls resolve to pinned FDEs or the _Unwind_Resume
PLT/JUMP_SLOT. The two sdallocx calls use a checked RELATIVE GOT slot.
Controls flip the prologue, reason and all five operands, omit a relocation
and swap callbacks for each wrapper. No helper, placed bytes or gate credit.

## Reproduce

From the repository root with Rust 1.95.0 and tool versions in [offline.log](offline.log)

```sh
d=research/work-items/RE-006-i3915-book-user-sweep
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
python3 "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Two clean `cargo +1.95.0 rustc --offline --locked --release --lib --
-Csave-temps -Crelocation-model=pie` builds use ThinLTO, opt-level 3,
256 CGUs and overflow checks. Registration checks overlap before and after.
Replay requires exactly the expected entries. Static work only. The key
collector body and call descendants remain unqualified. Next, reconstruct
the two 740-byte per-user callees and their guarded removal paths.
