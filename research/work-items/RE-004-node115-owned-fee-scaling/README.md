# RE-004 · #3913 · Owning fill fee conversion

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5027b50b3`. The [existing static study](../RE-004-node115-fee-scaling/README.md)
identified the five checked words. This study asks whether moving a split list
and unwinding on a failed conversion explains the entire 367-byte ELF VA
interval `[0x46a6860,0x46a69cf)`.

## Evidence

Change types: non-ui

Proof of change: The [independent Rust conversion](../../../src/node115-fees/src/owned_scaling.rs)
reproduces all 335 non-relocation bytes, including the cleanup paths. Eight
disp32 operands cover the remaining 32 bytes. This is one relocation-qualified
FDE and zero raw-equal FDEs. The separate 28-byte exception table matches
verbatim and contributes no window bytes.

Test results: [Offline validation](validation.txt) includes two object builds,
367 individual target bit mutations, the locked Rust suite and focused Python
controls. The Rust tests check all four optional combinations, transfer of the
original allocation, offsets and stride, the largest safe input and overflow
at each field. Only local Rust and offline analysis code run.

Runtime logs: [records.json](records.json) preserves the raw target body,
FDE coordinates, both body hashes, relocation symbols, linked destinations,
exception bytes and every difference. [rebuilt.hex](rebuilt.hex) is the
unmodified Rust object function, including zero relocation fields.

## Observations

The direct call at 0x4489d52 reaches the FDE. Each active word is multiplied
by 100, in order +0x60, +0x68, optional +8, optional +0x40, then +0x70.
The optional paths check the first word for one and exclude the signed
minimum sentinel at +0x28. On success the latter path preserves the three
words at +0x28, +0x30 and +0x38.

A plain multiply with overflow checks produced 373 bytes in the initial
probe. Strict multiplication gave the right size but called a multiplication
panic helper. At 0x1680c17 the actual helper references the 43-byte
`Option::unwrap` failure message at 0x46e992. Using checked multiplication
and unwrapping reproduces both the call kind and the cleanup.

* +0x10f, +0x11e and +0x12d are PC32 references to the diagnostic
  Location at 0x6493610, bound to `l1/src/fees/compute.rs:45:42`.
  The Rust object references its own unwrap site.
* +0x115, +0x124 and +0x133 are GOTPCREL calls via 0x64df830 to 0x1680c10.
* +0x160 calls via 0x64df4a0 to 0x635de30. Cleanup shifts capacity by
  five, passes the pointer, byte count and zero flags, and preserves the
  exception across the call. Rust emits `_rjem_sdallocx`.
* +0x16b is PLT32 to 0x63f0a50 with a verified `_Unwind_Resume` import.

## Inferences and limits

The vector and named fields model observed layout and moves. Element contents
and business names draw on the existing distribution model. This function
does not inspect split elements. The allocator identification is a build
hypothesis supported by the call shape. Neither the allocator nor other
helper bodies, personality routine, original file layout or whole executable
are matched here. Next compare the split consumer at 0x3c1ae50.

## Replay

From the repository root with the locked allocator packages available locally,
run the following commands. The probe builds tikv-jemallocator 0.6.0 with
Cargo and emits two independent ET_REL sets using rustc 1.95.0, LLVM 22.1.2,
edition 2021, optimization level 3, checked overflow, 16 codegen units and
ThinLTO. The exact argument lists are in [verify.py](verify.py).

```sh
p=research/work-items/RE-004-node115-owned-fee-scaling
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/node115-fees/Cargo.toml
python3 -m unittest tests.test_fee_active_scaling115 tests.test_fill_fee_scaling_115 tests.test_node115_fee_scaling_static tests.test_fees_closure_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x46a6860 --stop-address=0x46a69cf artifacts/node/115/hl-node
```
