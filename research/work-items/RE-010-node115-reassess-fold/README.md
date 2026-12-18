# RE-010 #3924 · ReassessFees leaf fold at 0x24e61b0

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis against reference checkout `be1da02bcc`. Action-dispatch
call path, one vendored-crates window. The question was how the central
fee selector populates a chunk and which data survives each error path.

## Observations

[census.json](census.json) contains the checked direct edges and bytes.
Each interval is a complete FDE, with an exclusive end and full instruction
decode. The first three caller names are inferred from the call chain and
[central builder](../RE-010-node115-reassess-central/README.md).

| Parent | Call | Target |
| --- | --- | --- |
| Central builder 0x2d55bf0..0x2d55d2a | 0x2d55c13 | 0x231f240 |
| Gather 0x231f240..0x231f5d1 | 0x231f2f2 | 0x29fada0 |
| Bridge 0x29fada0..0x29fb185 | 0x29fae4e | 0x24e61b0 |
| Leaf 0x24e61b0..0x24e63b8 | 0x24e626e | 0x2beafb0 |

Before the leaf call the bridge initializes three words (0, 8, 0) and
a context pointer. It passes a separate three-word iterator by address.
The leaf reads the first two iterator words, compares current to end,
steps by 96, copies 20 bytes from +72 and pairs them with a pointer to
+8. The call also loads four references through the context. A zero result
length skips insertion and releases allocated storage at stride 152.
The other path tests the vector niche, retains the key and pushes a 48-byte
row with the vector at +24. Growth uses slot 0x64e4d10 → 0x5962540.
Both sized frees use 0x64df4a0 → 0x635de30. Both resumes use PLT
0x63f0a50 and its _Unwind_Resume jump slot at 0x64ee178.

The first protected range [+176,+195) lands at +501 and drops the original
accumulator via 0x24accf0. The growth range [+279,+290) lands at +455,
releases the pending values and drops the moved vector via 0x2301d70.
Neither cleanup has a further protected call. Both 131-byte helpers
independently compare 123/131 raw and 123/123 outside two GOTPCREL
fields each. 0x2301d70 differs by four trailing DW_CFA_nop bytes under
the unwind comparator. The other frame compares equal. Both helpers have
existing rust-core registrations and receive no new credit.

## Reconstruction and controls

[fold.rs](fold.rs) implements the filter and calls Rayon 1.10.0
`Folder::consume_iter` on a mapped slice. The probe models ownership
during push with a guard and uses a non-unwinding Rust function with the
C ABI for exceptional release. That function itself compiles to the
131-byte drop specialization. The selector is a six-byte jump through
an unresolved query slot. Only synthetic tests provide a selector.

The ordinary [Rayon pipeline](native.rs) specializes the same operation
using ListVecFolder. Its compiler symbol, raw body and relocations are
in the archive. It produces the same 520 bytes as changing only the guard
release to Rust ABI. Both controls differ from the node outside relocation
fields at +493..+496, call panic_in_cleanup through a GOT field at +497
and add an LSDA entry [+483,+493) landing at +495. The node resumes
directly. The non-unwinding build matches 489/520 raw and 488/488 outside
eight four-byte RELA fields (addend -4). Its CIE, CFA, personality and
LSDA compare equal. Each destination is checked independently, including
both wrong-peer substitutions which pass a displacement-only comparison.
[offline.log](offline.log) covers every byte flip and unrelated symbol
control across all three bodies.

## Reproduce

From the repository root with rustc 1.95.0, pyelftools 0.33 and Capstone 5.0.7.

```bash
set -eo pipefail
p=research/work-items/RE-010-node115-reassess-fold
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
python3 -B "$p/census.py" --test
python3 -B -m unittest tests.test_unwind_comparison_115
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```

[census.py](census.py) builds twice in fresh directories under work, then
builds each negative control. It reuses the locked MIT
[bridge harness](../RE-002-node115-rayon-bridge-jobs/Cargo.toml) and its
allocator probe with an upstream row push to instantiate grow_one across
the crate boundary. It selects a cdylib to retain the relevant objects.
The release command in each temporary probe is

```bash
CARGO_TARGET_DIR="$PWD/target" RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all" \
  cargo +1.95.0 rustc --quiet --locked --offline --lib -j4 --release -- \
  -Csave-temps -Ccodegen-units=7 -Cllvm-args=--import-instr-limit=120
```

Two checkout roots reproduced the bodies but changed the disambiguators
in compiler symbols. The archive preserves the original names. For JSON
replay only, the verifier numbers 16-hex Rust hash suffixes and numeric
LLVM suffixes by first use within symbol fields. All symbol paths, repeated
references, field metadata and raw code must agree. In one checkout the
two positive builds must also reproduce the complete raw names.

Only the test build runs. Tests cover layout, empty and allocated-empty
values, seeded and growing vectors, ordering, repeated keys, selector
panic and guard cleanup. They do not force allocator failure. The census
option `--write` regenerates the raw archives. Rayon-core 1.12.1 emits two
static mutable reference warnings on this toolchain.

Original types, source ABI, meaning of the unused iterator word and
actual link placement remain open. The selector, bridge, gather,
allocator and growth bodies are outside this comparison. No vtable
reference occurs in these eight fields. No change to the identity gate.
