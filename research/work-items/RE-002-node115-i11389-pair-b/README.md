# RE-002 / #11389 pair B — Which serde byte reader fits the Action caller?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Allocation `foundation`, dependency `vendored-crates`. Initial checkout
`b3bf5274e4bec670e6f22d8c41234b90500762dc`. The shared checkout advanced to
`ba795cb0008e1b81050d2b19c43dc3b44dfcd76b` during verification.
Both local registry and cached origin/main progress still list the signed
candidate at this extent. No live PR lookup or submission was made offline.

**Result** — Two builds of serde_core's published
`U8Deserializer<rmp_serde::decode::Error>::deserialize_any` with serde's
`TaggedContentVisitor<u8>` reproduce the full 120-byte body outside all five
compiler relocations. Applying the checked placements reproduces 120/120 bytes.
The previous [Action packet](../RE-005-i3912-rmp-action-input/input.rs)
implemented the failure explicitly in its own ActionByte deserializer. Here
the compiler emits the upstream method itself. The verifier also confirms
the earlier model and this method have identical unplaced bytes. This
resolves a source variant for an existing window. No extra window or gate.

## Evidence

All VAs are original ELF coordinates. The .text file offset is VA minus
0x1000. FDE 0xe3c690 covers [0x3b6a760, 0x3b6a7d8). Entry saves RBX,
the straight-line body ends in RET and INT3 padding follows. The verifier
compares the object CIE and FDE range, augmentation and CFI bytes to #115,
checking the source PC relocation and target PC and CIE pointers separately.

The complete .text byte scan for E8/E9 rel32 to this entry finds only the
call at 0x36bd243 in the [Action reader](../RE-005-i3912-rmp-action-input/README.md)
at 0x36bd1f0. See [instructions](target.asm). At 0x2f988da MOVZX loads a
byte into ESI before the call at 0x2f988e3. The reader supplies a visitor
in RDX containing two slices, `type` at 0x45a144 and `internally tagged enum Action`
at 0x79da77. The helper zero-extends SIL at +8, stores unsigned tag 1
at +21 and returns an error through RDI. This fits the default visit_u8
to visit_u64 path and the visitor's expected string. Indirect callers are
unmeasured. The stripped ELF's nearest-symbol labels are incidental.

## Implementation and comparison

[probe.rs](probe.rs) retains both deserializer function pointers and
Error::custom for general formatting arguments. Retaining custom keeps
the format string in the reader. The tag type u8 is a stand-in for a
discriminant. The rejection precedes tag decoding, so the source-level
tag type and exact upstream release remain underdetermined.

| Complete candidate | Raw / 120 | Outside RELA / 100 | Differing fixed offsets |
|---|---:|---:|---|
| [Registered visit_i8](../RE-002-i3929-harness-same-extent-wave3/census.json) | 96 | 95 | 8, 10, 11, 21, 28 |
| Fresh I8Deserializer | 98 | 97 | 8, 10, 21 |
| Fresh U8Deserializer | 101 | 100 | none |

One target, zero unplaced raw-equal, one relocation-qualified, zero unmatched
with the new candidate. [Records](records.json) preserve all three bodies
and the placed result. Each field is four bytes with addend -4. The verifier
computes destination minus (VA + offset + 4) from the following hypotheses.

| Offset | Kind | Destination and support |
|---:|---|---|
| 34 | PC32 | 0x6472b48, matching 32-byte visitor vtable, size 32 align 8, RELATIVE at +24 to 0x3b5f020, method 24/24 raw |
| 56 | GOTPCREL | 0x64dfed0, RELATIVE to Unexpected::fmt 0x5c4f380, 593/593 fixed, [linked](../RE-002-node115-json-serde-format-link/) 705/705 |
| 78 | PC32 | 0x452a050, reference Display adapter 16/16 raw |
| 90 | PC32 | 0x44f07a, matching 30-byte invalid-type format encoding |
| 100 | PLT32 | 0x3046740, rmp-serde Error::custom, [linked](../RE-002-node115-rmp-shared-link/) 154/154 |

The local custom symbol is **157 vs 154 bytes**. The checker uses the
existing independently linked implementation for this destination and
keeps the mismatch. These are conditional placements, with no claim that
a single link reproduces the graph. No raw data or helper coverage added.

## Reproduce

Run from repository root with rustc/Cargo 1.95.0 and the packages of
[Cargo.lock](Cargo.lock) cached. Serde and serde_core 1.0.229 use MIT
or Apache-2.0, rmp-serde 1.3.0 and rmp 0.8.14 use MIT. Default features.
The yanked serde pin was retained from the
[existing lock](../RE-001-node115-alt-hhq-vec-visitors-58ca280/harness/Cargo.lock)
and pruned offline. No downloaded sources or patched crates.

```sh
p=research/work-items/RE-002-node115-i11389-pair-b
sha256sum artifacts/node/115/hl-node
bash "$p/build.sh"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Validation log](validation.log) uses a private offline copy of the Cargo
cache. [Build flags](build.sh) select release, 16 units, overflow checks,
ThinLTO, one job, saved objects and both LLVM cold inlining thresholds at
110. These are probe settings. An exploratory single-unit build outlined
visit_u64. With default ThinLTO thresholds and an extra String decoder
the unsigned method was only 12 bytes. Neither receives credit.
The verifier rejects both signed variants, 120 one-bit mutations, five
shifted bindings, both one-byte start shifts, truncation and omitted RELA.
Static only. Neither the captured binary nor probe was executed. Coordinator
owns repository checks and registry integration. Next isolate the local
Error::custom codegen difference with the allocator from the linked packet.
