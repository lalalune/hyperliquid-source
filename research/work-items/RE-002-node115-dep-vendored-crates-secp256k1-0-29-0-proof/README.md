# RE-002 #3929 · Placement of the #115 verification context initializer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `7f21f18d2f99514a8d8d5c84635931ecb883bada`. All addresses are
ELF virtual addresses unless specified. Component action-wire, dependency
vendored-crates with a rust-core formatting helper.

Can disjoint references predict the ten fields left open by the unlinked
comparison in [action recovery](../RE-010-node115-action-public-recovery/README.md)?
The existing rows already qualify the two bodies. This packet adds an isolated
Rust LazyLock probe, compiler invocation, placement and unwind verifier, raw
log and manifest. No new windows, registry edits, or gate changes.

| Registered start | Unlinked equality | Fields | With predicted fields |
|---|---:|---:|---:|
| 0x5c4dfd0 verification_only | 109/137 | 9 | 137/137 |
| 0x5c4de70 LayoutError Debug | 21/25 | 1 | 25/25 |

## Evidence and placement assumptions

* The [inventory](../RE-002-node115-vendor-inventory/inventory.json) records
  only src/context.rs for this spelling. The [build record](../RE-002-build-provenance/provenance-115.json)
  gives file offset 0x44f9f7 for the vendor directory token. The full path
  starts at 0x44f9da. The archive check compares every retained file in
  src/node115-consensus/vendor for these crates, including manifests, and
  checks exact src/ membership. All 22 and 89 retained files match. The
  checkout omits upstream material outside src/, including changelogs.
  The tree hashes cover sorted relative path, NUL and binary file SHA-256
  for each retained file. Local source identity holds for this subset.
* The registered recovery caller at 0x1536a90 uses RIP references at
  0x1536c9b and 0x1536f29 to the same cell and at 0x1536c6a and 0x1536f42
  to its state. The 16-byte probe static agrees with that cell at
  0x64f00a0, including initial state 3. Its absolute initializer symbol
  corresponds to the target RELATIVE addend 0x5c4dfd0.
* The 0x101 flag reaches both native calls. The unsigned layout bound
  branches to the unwrap path, sizes through 15 use mallocx with flag 4,
  larger sizes use malloc, and the null path calls handle_alloc_error.
  The success path tail-jumps to preallocated_create. All four local
  edges land on instruction boundaries. The six external symbols use
  registered helper labels, extents and hashes, each with one matching
  RELATIVE slot. These are inherited helper identifications.
* The compiler emits a 69-byte filename plus NUL and a 204,73 Location.
  Its unique pointer and record locate 0x64c1d10. Assuming the compiled
  32-byte vtable immediately precedes it gives 0x64c1cf0. Its +24 RELATIVE
  selects the helper. The compiled pair of contiguous literals occurs four
  times. Requiring the following message referenced by the separate
  [Display](../RE-002-node115-secp256k1-error-display/README.md) instruction
  at 0x5c4dead leaves one placement. Both adjacency choices are layout
  hypotheses tested against the measured functions.
* The verifier compares unchanged spans and computes each four-byte
  S+A-P or GOT(S)+A-P independently. Neither measured body supplies
  placement values. [offline.log](offline.log) preserves object and node
  hex, raw offsets, relocation symbols, helper hashes and controls.
  Of 40 field bytes, eight already agree raw. No masks or code edits.
* The actual .eh_frame_hdr entries lead to FDEs 0xfdeed0 and 0xfdeea8.
  Both reference the matching 24-byte CIE. The verifier decodes the
  backward CIE references and signed PC-relative starts, checks both
  ranges and compares augmentation and CFI bytes. The initializer record
  grows from 36 to 40 bytes including the length word, with four extra
  DW_CFA_nop bytes. The formatter stays at 20. Raw FDEs differ.
  Corrupt opcode, create displacement, source line and CFA offset inputs
  fail byte checks. The v0_11 size slot predicts d8e48900 instead of
  c8e48900, distinguishing the native families at this call.

## Offline reproduction

From the checkout root with Python 3.12.3, pyelftools 0.32, Capstone 5.0.7,
rustc +1.95.0 (59807616e) and the three cached .crate inputs listed in
offline.log. Their hashes come from the [context pair lock](../RE-001-node115-secp-global-contexts/Cargo.lock).
For the full archive comparison place the original secp256k1-0.29.0.crate
and secp256k1-sys-0.10.0.crate from static.crates.io/crates/{crate-name}/
in work/. The inventory checksums are enforced before reading members.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-secp256k1-0-29-0-proof
make doctor >work/doctor.log 2>&1
make verify >work/verify.log 2>&1
python3 -B "$p/replay.py" work >work/check029.log
diff -u "$p/offline.log" work/check029.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Without the two optional archives, omit the work argument and compare
against the log excluding lines beginning with "archive ". The build uses
sequential direct rustc invocations, std/alloc/recovery, prefixed allocator
bindings, optimization 3, checked overflow, vendor path remapping and
ThinLTO with a no-op linker. No C compilation, execution of the probe or
node, signing or key use. These inputs exhibit one compatible build.
They cannot exclude private changes elsewhere, identify historical flags
or prove the complete native archive, final link or runtime behavior.
A next check would independently place the recovery caller's Once vtable.
