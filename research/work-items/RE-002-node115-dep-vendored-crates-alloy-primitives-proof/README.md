# RE-002 #3929 — Alloy Log encoder and native caller on #115

Linux x86-64 hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Scope is this packet only. Static target analysis plus an independently written
MIT probe of public MIT OR Apache-2.0 crates. No captured code was executed.

## Finding

Catalogue window `node115-ovf-vendor-14505e0` attributes a compatible encoder
to alloy-primitives 1.7.3. An independent 1.4.1 build reproduces the same 648
non-relocation bytes of the 656-byte FDE, including its checked adds. The eight
linked differences are at exactly the catalogue offsets. This establishes a
second compatible source candidate and rules out uniquely identifying a release
from this comparison. The earlier 1.7.3 build was not rerun.

The inventory and build-provenance records agree with one unversioned
`z_vendor/alloy-primitives/src/log/mod.rs` path at file offset 0x447a37.
The full absolute string starts at 0x447a1a. Three RELATIVE addends reference
it. No separate alloy-primitives fork directory appears in that inventory.
Local edits, exact lock, compiler options and feature unification remain open.

## Observations

The verifier decodes the selected PC-relative FDE start/range fields at the
indexed .eh_frame offsets, checks complete instruction tiling and internal
direct jump destinations, then follows selected edges. Addresses are ELF VAs.

* The rebuild's object relocations are PC32 at +392 and GOTPCREL at +398,
  both four bytes with addend -4. Only those fields are excluded. The linked
  LEA at 0x1450765 selects 0x63f6038 (195:13). The indirect call at 0x145076c
  selects 0x64df520, relocated to 0x1681da0, whose message starts with
  “attempt to add with overflow”. The local image resolves to the corresponding
  file coordinate and named panic helper. Redirecting only the target LEA in
  memory to a real 205:13 descriptor survives masking and fails semantic validation.
* In the 3,482-byte caller at 0x43144e0, backedges to 0x43148b0 and 0x4314c20
  each advance an index by 80. Each loop reads +40, conditionally dereferences
  +32 for a singleton, and reads +16. Payload carry paths use 0x63f6050
  (205:13), outer length carries use 0x63f6068 (206:9). Both running sums
  branch separately to 0x4315215, loading a saved descriptor for alloy-rlp
  encode.rs 409:9. All three paths use the same overflow GOT slot.
* The output loop passes R15, RBX and 0x64851b8 in RDI, RSI and RDX.
  At 0x4314ded the GOT slot 0x64dfba0 resolves to 0x14505e0. R15 advances
  by 80. The encoder loads slots +56 and +72 from RDX. For this table six
  RBP calls resolve to 0x43c6790 (memcpy import and length update), nine
  R13 calls to 0x43bdc90 (store SIL and increment length). Both slow paths
  call 0x43bd910. Counts are static call sites.

## Interpretation and limits

These are consistent with two inlined RLP length passes and a Log encoding
pass into a growable byte buffer. For valid logs the observed 21-byte address
term, signed singleton test, 33-byte topic term, shift by five and 56-byte
header thresholds yield the length model in verify.py. The probe compares it
with public encode and length over 420 combinations, including zero through
four topics and singleton 127/128. This tests a manual interpretation.
No dynamic target behavior, complete caller reconstruction, private type,
allocator, other vtables, malformed layouts or whole-ELF equivalence is claimed.

The cached alloy-rlp 0.3.8 list accumulation is at 377:9. Line 409 is a test
assertion. Thus this graph fails the caller coordinate check despite the
encoder match. Neither the non-LTO nor exploratory thin/fat LTO sum probe
reproduced the two inline loops (each retained a length call). No LTO pin
follows. Coordinator should attach the alternate source and resolved edges
to the existing window only. Zero new registerable bytes or gates.

## Evidence

From the checkout root on Linux AMD64 with rustc +1.95.0, GNU ar, Python,
Capstone 5.0.7, pyelftools 0.32, the FDE index and cached Cargo.lock inputs:

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-alloy-primitives-proof
make doctor
make verify
python3 "$P/verify.py" >work/alloy-log-replay.log
diff -u "$P/offline.log" work/alloy-log-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The verifier runs Cargo +1.95.0 build with --release --locked --offline -j2
under work/alloy-log-115. Cargo.toml enables checked overflow and pins
alloy-primitives 1.4.1 with rlp and alloy-rlp 0.3.8 without defaults.
Cargo.lock records archive hashes. offline.log includes source hashes, FDE
hashes, focused disassembly, object comparison and negative control.
