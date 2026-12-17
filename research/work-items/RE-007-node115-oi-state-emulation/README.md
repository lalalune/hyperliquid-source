# RE-007 #3920: Do the dex-registry OI-state encoders reproduce the bytes the #115 writers emit?

- Component ID: `dex-registry` (issue #3920).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `3f48b10a5548356ef9f898c3870d5bc848f4de5e`.
  No reference source was used.
- Claim status:
  - Observation: the bytes in [`oracle.tsv`](oracle.tsv). Each record is the output
    of a #115 function run on controlled inputs in the shared offline interpreter
    `tools/x86_115.py`. The interpreter only reads the ELF; the captured node is
    never executed.
  - Inference: the names of the writer config bytes (bool flags, rmp-style bytes
    mode), the container type names (ring buffer / B-tree) and that flag value 2 is
    unreachable.
  - The Rust result is independently written and only compared with the oracle.
- Scope included: validation of the encoders landed in `48a8f7ddd` (Hip3
  `asset_to_oi_cap`) and `830f7c7ac` (the four `Main` OI fields) against emulated
  #115 output. That covers the full `Main` arm of the envelope `0x2bc2700`, the Hip3
  field helper `0x2ce96a0`, and the uint, sint, array-header and str writers. The scope
  also includes widening the Rust `asset_to_oi_cap` key from `u32` to `u64`.
- Scope excluded:
  - the Hip3 arm's other fields;
  - deserializers and the code that mutates these fields;
  - the buffered map-loop paths for 2^32 or more entries;
  - which container form live state holds;
  - any progress gate.

## Answer

Yes, for every representable vector. The #115 code ran on 106 vectors. The Rust
encoders produce byte-identical output for all of them except one documented case:
a Hip3 ring-buffer container whose order is not ascending, 6 vectors. Those vectors
cannot be expressed in the `BTreeMap` model.

| Group | Vectors | Rust encoder compared | Result |
| --- | --- | --- | --- |
| uint / sint / array header / str | 12 / 21 / 7 / 6 | `msgpack::write_u64`, `write_i64`, `write_array_len`, `write_str` | 46/46 equal |
| `Main` arm of `0x2bc2700` | 24 = 4 values × array/map × `+0x1c` ∈ {0,1,2} | `DexMetadata::Main::encode_msgpack` | 24/24 equal, unchanged since `830f7c7ac` |
| Hip3 `asset_to_oi_cap` helper `0x2ce96a0` | 36 = 6 containers × 2 modes × 3 | the field inside `Hip3Schema::encode_msgpack` | 30/30 equal after the key widening; 6 ring-order vectors differ, as the test asserts |

The run also settles three items that earlier packets left open:

1. **Keys are 64-bit.** Ring slots are 16 bytes, with the key at +0 and the value at
   +8. B-tree keys sit at stride 8. `0x2ce96a0` writes the keys 2^32, 2^33,
   k·2^32 (for k < 16) and 2^64 − 1 as `0xcf` plus 8 bytes. The `Main` override loop,
   which is the same code, does the same for 2^40. `Hip3Schema::asset_to_oi_cap` is now
   `BTreeMap<u64, u64>`. Before this change the oracle test did not compile:
   `expected BTreeMap<u32, u64>, found BTreeMap<u64, u64>`.
2. **Writer byte `+0x1c` = 2 gives the same bytes.** For every `Main` and
   `asset_to_oi_cap` vector, the values 0, 1 and 2 give identical output. Value 2
   selects the buffered tuple path in the entry writers. The first u64 element flushes
   the empty buffer as an array header of 2 (`0x92`), so these fields need no extra
   model.
3. **Struct-as-map flag 2 is not a reachable state (inference).** The buffered paths
   copy the config with `and ecx, 0xff0101` (`0x2202309`, `0x2251a49`, `0x2246a6d`).
   That keeps only bit 0 of `+0x1a` and `+0x1b` and all of `+0x1c`, which marks the
   two flags as bools.

## Evidence

The harness builds three images on the interpreter heap:

- **Writer:** `Vec<u8>` with cap at +0, ptr at +8 and len at +0x10. The bytes at
  +0x18..+0x1c are, in order: a u16, bool `+0x1a`, the struct-as-map bool `+0x1b`
  and the byte `+0x1c`. The initial capacity is either 0 (dangling pointer, which
  forces the grow path) or 4096.
- **Pair container** (both forms are read by `0x21f4f80`, `0x21f3d10` and
  `0x2ce96a0`):
  - When word 0 is `0x8000000000000000`, it is a B-tree `[tag, root, height, len]`.
    Each node has keys at +8, values at +0x60, `parent_idx` at +0xb8 (u16), `len` at
    +0xba (u16) and edges at +0xc0. Leaves are 0xc0 bytes and internal nodes 0x120.
    The iterator is `0x2388170`.
  - Otherwise it is a ring `[cap, ptr, head, len]` with 16-byte slots, iterated from
    `head` and wrapping.
- **Key set** (`0x2246990`): `[root, height, len]`, with nodes holding keys at +8,
  `parent_idx` at +0x60, `len` at +0x62 and edges at +0x68. Leaves are 0x68 bytes
  and internal nodes 0xc8. The iterator is `0x2386c70`.

A `Main` value is the tag `0x8000000000000000`, followed by recent at +0x08, override
at +0x28, `bucket_millis` at +0x48, `last_bucket` at +0x50 and the set at +0x58.

Every other callee runs from #115 bytes. The 26 bodies listed in `verify.py` (FDE
extents and SHA-256 in `validation.txt`) are entered only at exact FDE starts. Two
callees are modelled:

- `0x231e050`, the `RawVec<u8>` reserve slow path. Its contract is checked:
  `rsi` = len, `rcx` = `r8` = 1. The new capacity is `max(2·cap, len+add, 8)`.
- `memcpy`, through GOT slot `0x64df508`.

Any other call halts the run. The interpreter also checks that the stack is
balanced and that callee-saved registers are preserved on every return. It executed
211,357 steps, and the per-body instruction counts are in `validation.txt`.

The containers include:

- empty rings and empty trees;
- wrapping rings (cap 5 head 3, cap 4 head 1, cap 8 head 5, cap 16 head 9);
- B-trees of height 0, 1 and 2, including a 71-key set with two levels of internal
  nodes;
- 16-entry containers (header `0xdc 00 10`);
- every signed width boundary, and keys and values up to 2^64 − 1.

## Negative controls

- **Code bytes:** 12 of 12 patches of the running functions change the vectors they
  touch (`validation.txt`):
  - both `0x92` pair headers;
  - the sint fixint bound;
  - the guard's `last_bucket` displacement;
  - both ring strides;
  - both iterator key offsets;
  - the oi key gate;
  - the `0x90` array base;
  - the uint `rol 8`;
  - the set writer's header call redirected to the map-header writer `0x25e7540`.
- **Decoy models:** 48 of 48 differ from the #115 bytes. They are the pre-fix map form
  (`0x80|n`, with bare keys and values) and keys truncated to u32.
- **Digest:** `verify.py` refuses an input with another digest.
- **Base tree:** with the pre-change `schema.rs` the oracle test does not compile.
  The landed `Main` and primitive encoders pass unchanged (the `landed` tree in
  `replay.sh`).

## Reproduce

From the repository root, with Python 3.12.3 (standard library and the repository's
`tools/x86_115.py`, `elf_index.py`, `fde_extents.py`) and Rust/Cargo 1.95.0 (offline):

```sh
sh research/work-items/RE-007-node115-oi-state-emulation/replay.sh
(cd research/work-items/RE-007-node115-oi-state-emulation && sha256sum -c MANIFEST.sha256)
```

`replay.sh` runs these steps:

1. It hashes the ELF and runs `verify.py`. The script re-derives `oracle.tsv` and
   fails on any difference. It also runs the decoy and code-byte controls.
2. It checks the digest refusal.
3. It runs `cargo test` on four trees extracted from the base commit:
   - `base`;
   - `landed`: base plus the primitive and `Main` oracle tests;
   - `red`: base plus the full oracle test;
   - `fixed`: red plus the new `schema.rs` and `integration.rs`.
4. It runs the `src/exchange` tests on the current tree. `validation.txt` is the raw
   output: 131 passed, 0 failed.

## Implementation and comparison

- `src/dex-registry/src/schema.rs`: the `asset_to_oi_cap` key is now `u64` and the
  conversion in `encode_oi_cap_pairs` is dropped.
- `src/dex-registry/tests/oi_state_emulated.rs` replays `oracle.tsv`:
  - the primitives through `msgpack`;
  - every `Main` row through `DexMetadata::Main`, with entries in the order the native
    container yields them;
  - every `asset_to_oi_cap` row through `Hip3Schema::encode_msgpack`.

  For each `asset_to_oi_cap` row there must be exactly one splice point. At that
  point the encoding with the vector map equals the encoding with an empty map, with
  the #115 empty field replaced by the #115 field bytes. Unordered ring rows must
  have no splice point.
- `src/dex-registry/tests/integration.rs`: the existing `asset_to_oi_cap` test uses
  u64 keys. Its expected bytes are unchanged.
- `src/exchange/src/perp_caps.rs` looks up `u64::from(key)`. It keeps its
  `u32::try_from` gate, so exchange behaviour is unchanged.

No compiled-code comparison, byte window or binary-equivalence claim is made.

## Results and limitations

- Results: 106 records; 46 + 24 + 30 equal; 6 ring-order records divergent by
  construction; 12/12 code-byte controls; 48/48 decoys; base, landed, red and
  fixed runs as described above; 131/131 exchange tests. No progress gate is
  requested.
- **Ring order:** for a ring container, #115 writes entries in ring order. The Rust
  `Hip3Schema` keeps a `BTreeMap`, so it writes ascending order and matches only rings
  that are already sorted. Which form live state holds, and whether rings are kept
  sorted, is unresolved. The `Main` fields use `Vec` and model both forms.
- **Not exercised:**
  - the buffered map-loop paths taken when the length is 2^32 or more (allocation
    at `0x22022e1`);
  - the `bin` path of the tuple end stage (`0x25e80c0`);
  - the error results of the writers.
- **Exchange lookup:** `perp_caps.rs` still returns `InvalidLayout` for an asset of
  2^32 or more before the lookup. The native lookup was not traced, so that gate is
  left to the exchange lane.

Next question: which form does the `asset_to_oi_cap` deserializer build? Trace the
visitor of this hybrid container to find whether it produces the ring (`[cap, ptr,
head, len]`) or the B-tree (`0x8000000000000000`) form, and whether it sorts. Then
decide whether `Hip3Schema::asset_to_oi_cap` must keep container order like the
`Main` fields.
