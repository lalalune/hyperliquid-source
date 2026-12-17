# RE-001 #3925 vault creation context, part-vaults-02

Linux AMD64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested from 36e3c7ec648ba31f497bcd23c871e9c6cfdd5220 with the accompanying
`src/node115-vault-create-context/lib.rs` change. Only that crate and this packet
are in scope. The crate has one Rust root and includes the sibling
node115-vault-identity-guards module by path. No external Cargo dependencies.

## Observations

The prior RE-001-node115-vault-create-context packet establishes the zero mode
and identity roles. Its writer leaves +8..+0x8c opaque. The new opt-in writer
connects 108 more bytes to the adapter snapshot on the same successful path.
The defaults alone are already modeled in src/vaults/src/lifecycle.rs.

* At 0x2c3d6b1 the adapter holds RDX in RBP and RSI in R13. The saves to
  stack +0x30 and +8 pair with restores at 0x2c3db26 and 0x2c3db1c.
  Take JNE at 0x2c3db33 and fall through JE at 0x2c3db8d. Before the
  intervening call, R15 preserves the base while EBP takes its byte +0xb9a.
  The qword +0x60 and dword +0x68 go to stack +0x248 and +0x250.
* At 0x2c3dc3e EDX carries BPL, R9 carries R13 and the last push supplies
  the snapshot pointer. Six pushes, 0x2e8 frame bytes and the return address
  put that argument at wrapper RSP+0x320. RELATIVE slots 0x64e7b90 and
  0x64e7bb0 bind the wrapper and the subsequent 0x44ae810 call.
* Relative to RSI = RSP+0xc8 at that call, six R9 qwords from +0x10..+0x40
  occupy +0x20..+0x50. Then come qwords 0, 8, 0, 0. With R8B zero,
  +0x70 takes the bits at 0x4593e0. CMP DL,3 and SETE select entry 1
  of 0x454110 only on equality, storing at +0x78. The snapshot fills
  +0x80..+0x8c immediately before the derived identity. All ranges half-open.

## Evidence

Change types: non-ui

Test results: Boat Linux x86-64, rustc 1.95.0, Capstone 5.0.7. From repository root

```sh
p=src/node115-vault-create-context
d=research/work-items/RE-001-node115-part-vaults-02-proof
make doctor
make verify
cargo +1.95.0 fmt --manifest-path "$p/Cargo.toml" -- --check
cargo +1.95.0 test -j2 --locked --offline --release --manifest-path "$p/Cargo.toml"
python3 "$d/verify.py" > work/vaults02-replay.txt
cmp "$d/offline.txt" work/vaults02-replay.txt
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Proof of change: 8 unit tests pass. The separate probe links the release
crate and compares all 256 selector images against a static interpretation
using decoded load/store displacements, widths, immediates and ELF data.
Lengths cycle through 3..50 and 10..250 inclusive. A one-bit overlay
on the actual CMP immediate after authentication changes exactly rows 2 and 3.
The original writer retains its narrower contract.

Runtime logs: tests.txt and offline.txt include test output, selected raw
instructions, branches, FDEs and comparison results. An initial local build
failed on a stray slash while inserting the function, corrected before replay.

## Inferences and limits

Commission and lockup are inferred names for binary64 values 0.1 and
20.0/86400.0. The twelve copied bytes have no assumed type. Register flow
is manually interpreted under SysV preservation and ordinary non-aliasing
of the saved locals. Fixtures use opaque pointer bits. No dereference,
ownership transfer, adapter validation, selector reachability, helper effects
or successful deposit is established. Context +8..+0x20 keeps its canary.
No captured execution, normalization, compiler identity or new registerable
window. The three supplied leads have FDEs but no full-body comparison here.
0x44ae320 already has a catalogue row. No gate changes.
