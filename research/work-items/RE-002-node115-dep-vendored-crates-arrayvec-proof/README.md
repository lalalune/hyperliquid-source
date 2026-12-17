# RE-002 #3929 · ArrayVec in the node #115 decimal formatter

Linux AMD64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The new result binds the error vtable left open by
[decimal display source](../RE-002-node115-rust-decimal-display-source/README.md)
to the [integrated](../RE-002-node115-integrated-node-windows/README.md)
58-byte CapacityError Debug body. It also accounts for a different adapter
sequence in two independent builds. These windows already have catalogue
entries. No additional byte credit or gate change is proposed.

## Observations

The replay reads the actual PC-relative FDE headers using the common CIE at
0xca6ed8 and checks contiguous disassembly. Addresses below are ELF VAs.
In the 1,541-byte worker at 0x5c43040, two equality branches lead to
Locations for rust_decimal/src/str.rs lines 27 and 30, column 15. These
are the digit and zero pushes into ArrayVec in the local 1.36.0 source.
The paths join at 0x5c435c4 with the four-byte payload stored via RDX.
RCX takes 0x64c1050, alongside a 43-byte Result unwrap diagnostic.
The indirect call at 0x5c435de resolves to 0x1680c30. That helper pairs
RDX and RCX on the stack and installs 0x1687260 as their formatting callback.
The callback reads the method at table +24 and tail jumps with the payload
pointer. The table starts with 0, 4, 4. R_X86_64_RELATIVE at 0x64c1068
binds the method to 0x5c45d20. The verifier changes this decoded addend by
one byte in memory and requires rejection independently of file hashing.

Four separate unsigned branches after comparing r11d against 32 reach
0x5c435e4. Their Location at 0x64c13c8 resolves to the 66-byte path at
0x44dd1d, line 234 column 33, before calling 0x1681e40. This agrees with
the z_vendor offset 0x44dd3a in [build provenance](../RE-002-build-provenance/provenance-115.json)
and the sole ArrayVec file in [inventory](../RE-002-node115-vendor-inventory/inventory.json).
The expression in both releases is the remaining-capacity subtraction in
ArrayString::try_push. These are distinct from the two ArrayVec unwrap edges.
Static edges do not demonstrate reachability on valid decimals.

## Source comparison and limits

src/hl-node/Cargo.toml and Cargo.lock select local rust_decimal 1.36.0
and arrayvec 0.7.9. The former requests arrayvec 0.7 without default
features. The latter records VCS f1a57539648565150cace9873f86240a7186aa0e.
The earlier display reference locks 0.7.6 at archive SHA-256
`7c02d123df017efcdfbd739ef81735b36c5ba83ec3c59c80a9d7ecc718f92e50`.
Both sources carry MIT/Apache-2.0 terms. The two errors.rs files differ,
including literal "CapacityError" versus stringify!(CapacityError) in 0.7.9.
The probe uses rustc 1.95.0 as in the ELF comment, edition 2018, -O,
overflow checks enabled and no feature cfg. These are experiment settings.
The vendored tree is repository input, with no independent archive
authentication here. Neither an exact target release nor the presence or
absence of a private fork follows from these measurements.

* Rehashed prior thin-16 body and fresh objects each agree at 46/58 raw
  bytes. Linked probes agree at 44/58. All agree at 42/42 outside the fresh
  object's PC32 fields at +7, +19, +38 and GOTPCREL at +49, each four
  bytes with addend -4. The prior object's first addend differs.
* Both linked builds reproduce all 21 string bytes and 18 template bytes
  through the first and third references. The last resolves through
  0x64df6f0 to 0x1680500, identical across 448 bytes to core::fmt::write.
* The second reference reaches 0x5c46180. Its 19 bytes differ from the
  source adapter at offsets 2, 5 and 8 outside the tail displacement.
  The target jumps directly to 0x167fa70. Both probes pass through an
  extra 18-byte shim. Symbolically following only the moves gives the
  same RDI, RSI and RDX inputs to Formatter::pad. That helper agrees at
  1049/1065 raw bytes and all 1049 outside four decoded RIP disp32 fields.
  Its transitive data and call targets remain unchecked here. This supports
  the formatting interpretation without proving identical code generation,
  full panic behavior, whole-crate identity or node equivalence.

## Evidence

Change types: non-ui

Test results: Run from the repository root on Linux x86-64 with work/ present,
the materialized ELF, rustc +1.95.0, Python with tarfile data filter,
Capstone 5.0.7, pyelftools 0.32 and the pinned 0.7.6 crate in the standard
Cargo cache. The older release emits two lifetime syntax warnings.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-arrayvec-proof
make doctor
make verify
python3 "$p/replay.py" >work/arrayvec-recheck.log
diff -u "$p/offline.log" work/arrayvec-recheck.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The replay checks the incoming dispatch, corrupt binding,
source objects, linked probes and adapter argument flow. Only fresh probe
executables run. The probe fills both containers to 32 and checks overflow.

Runtime logs: [Offline stdout](offline.log). Linked probe addresses depend
on the toolchain. The exact tested revision accompanies the submission.
