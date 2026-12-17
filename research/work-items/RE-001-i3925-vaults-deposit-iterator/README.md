# RE-001 #3925 · Vault iterator callees on node 115

Linux x86-64 ELF virtual addresses in `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `42a0081a45`. Static only. Which iterators serve the spot check in
`Vault::modify` and the cleanup in the deposit share update?

| Caller instruction | Complete .text FDE | Bytes equal before masking | Classification |
| --- | --- | ---: | --- |
| 0x44ad759 | 0x3c6d040..0x3c6d0f4 | 180/180 | foundation, L1Map iterator |
| 0x44ae30a | 0x44e46e0..0x44e473a | 82/90 | rust-core, drop_in_place |
| 0x44e4726, 0x44adf28, 0x44ae116 | 0x3905690..0x3905a3a | 906/938 | existing rust-alloc control only |

The first two extents were absent from the registry. Neither adds first-party vaults bytes.
The 2468-byte and 2367-byte callers remain uncompared. There is no change to the
whole-component denominator or identity gate.

## Observations and inferences

* The caller at 0x44ad030 copies 72 bytes of iterator state and tests for tag 2
  at 0x44ad7b3. The compact path steps by 40 and ORs the words at row offsets
  32 and 16. The other path calls a tree iterator. See
  [behavior gates](../RE-001-node115-vaults-behavior-gates/README.md) for the
  spot-balance interpretation. The probe projects a u32 key and four u64 words
  using the in-tree L1Map and a wrapper as in
  [the iterator study](../RE-001-i3928-core-logic-wave3/README.md).
  The bare iter method produced 191 bytes during exploration. Constructing the
  wrapped iterator directly gave the 180-byte function with no relocations.
* At 0x44ae305 the deposit cleanup takes the address of the iterator on the stack,
  calls the drop and resumes unwinding. The small arm shifts capacity by five
  before deallocation. The tree arm repeatedly calls the same dying_next as
  the two normal paths. The 20-byte account and f64 amount follow the
  [deposit probe](../RE-001-i3925-vaults-deposit-shares-narrow/README.md).
  These projected types are sufficient to reproduce code generation. The bytes
  alone do not uniquely identify Rust types, field names or full caller semantics.

## Reproduction and limits

Run from the root with Python 3, Capstone 5, pyelftools and Rust 1.95.0.

```sh
p=research/work-items/RE-001-i3925-vaults-deposit-iterator
python3 -B "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$p/harness/Cargo.toml"
python3 -B tools/vaults_registry_i3925.py --overlaps
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Two clean ThinLTO builds must yield identical object functions, symbols and RELA
records. The verifier compares unmodified sections in bodies.bin and records
raw difference offsets in records.json. Only compiler RELA fields are masked.
The cleanup uses GOTPCREL at +43 for sdallocx and PLT32 at +71 for the exact
rebuilt dying_next symbol. The control checks all eight operands including
two navigate.rs Locations with file bytes, line and column. Every target byte
is flipped separately, including masked operands whose destinations must still
match. No placement, captured execution, linked layout or unwind identity claim.
