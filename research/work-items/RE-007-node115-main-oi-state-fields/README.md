# RE-007 #3920: How does node #115 write the four `Main` per-DEX state fields?

- Component ID: `dex-registry` (issue #3920).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `7453b0b39b790a052f7769609325b919c98ba6fa`.
  No reference source was used.
- Claim status:
  - Observation: the instruction facts below.
  - Inference: the MessagePack reading (`0x92`, `0x82`, `0x90|n`, negative fixint,
    `0xcc`..`0xd3`), the rmp `write_sint` identification of the signed writer, and the
    B-tree set layout.
  - The Rust result is an independently written encoder.
- Scope included: the helpers that the `Main` arm of the Main/Hip3 envelope calls for
  `asset_to_recent_oi` (value+0x08), `override_max_oi_per_second` (value+0x28),
  `reset_recent_oi_bucket_guard` (value+0x48) and `assets_at_open_interest_cap`
  (value+0x58). They are checked down to the integer writers, in all three serializer
  copy families. The scope also includes the matching typed fields in
  `src/dex-registry/src/schema.rs`.
- Scope excluded:
  - the code that updates these fields;
  - the deserializers;
  - writers whose byte `+0x1c` is 2, and the struct-as-map flag value 2;
  - unwinding pads;
  - any progress gate.

## Answer

The envelope packet
[`dex-registry-main-hip3-state-codec-115`](../dex-registry-main-hip3-state-codec-115/README.md)
pinned the `Main` arm only down to "keyed helpers" and "value helpers". Rust kept all
four fields as opaque byte vectors. The test fixtures filled them with `0x80` (an empty
map) and `0xc0` (nil), which #115 never writes for these fields. #115 writes them as
follows:

| Field (value offset) | #115 bytes |
| --- | --- |
| `asset_to_recent_oi` (+0x08) | `array_header(n)`, then `0x92 uint(key) int(value)` per entry |
| `override_max_oi_per_second` (+0x28) | `array_header(n)`, then `0x92 uint(key) uint(value)` per entry. This is the `asset_to_oi_cap` loop itself |
| `reset_recent_oi_bucket_guard` (+0x48) | `0x92` (array mode) or `0x82` (map mode), then `last_bucket` = uint(guard+8), then `bucket_millis` = uint(guard+0). The keys are written only in map mode |
| `assets_at_open_interest_cap` (+0x58) | `array_header(n)`, then `uint(key)` for each 8-byte key in B-tree order |

The two pair fields share the container of `asset_to_oi_cap`
([RE-007-node115-hip3-oi-cap-pairs](../RE-007-node115-hip3-oi-cap-pairs/README.md)).
That container is a 16-byte-element ring buffer, or a B-tree form when its first word
is `0x8000000000000000`.

The `int` is the shortest signed form:

- `-32..=-1`: one byte;
- below that: `0xd0`, `0xd1`, `0xd2`, `0xd3`;
- from 0 up: the unsigned forms.

`DexMetadata::Main` now holds typed values: `Vec<(u64, i64)>`, `Vec<(u64, u64)>`,
`RecentOiBucketGuard { last_bucket, bucket_millis }` and `BTreeSet<u64>`. It encodes
them in the #115 form.

## Evidence

Coordinates are ELF virtual addresses (`.text` file offset = VA − `0x1000`). Extents
are `.eh_frame` FDE `[start, end)` values. `verify.py` checks each body's SHA-256 and
that it decodes exactly to its FDE end.

| Step | Copy 1 | Copy 2 | Copy 3 | Pinned facts (all copies) |
| --- | --- | --- | --- | --- |
| `Main` arm | `0x2bc2700` | `0x44f6f40` | `0x549d760` | `lea r8, [r14 + 8]`, `mov ecx, 0x12`, call to the recent field helper. `lea r8, [r14 + 0x28]`, `mov ecx, 0x1a`, call to the override field helper. `lea rsi, [r14 + 0x48]`, then the inline key `0xbc` (only when `[writer + 0x1b] == 1`), then `mov rdx, r15` and a call to the guard. `mov edx, 0x1b` key, `add r14, 0x58`, `mov rdx, r14` and a call to the set writer |
| field helpers | `0x21f4f80`, `0x21f3d10` | `0x4125e20`, `0x4126a10` | `0x526fb90`, `0x5270c20` | The key string is written when `[r14 + 0x1b] != 0`. The value's first word is compared with `0x8000000000000000`. The ring slices use `shl 4` (16-byte entries) and iterator tag `2`. The helpers then call the recent loop and the `asset_to_oi_cap` loop, respectively |
| recent loop | `0x2251960` | `0x4154e10` | `0x52cbfb0` | After normalising the instructions (body-internal targets made relative, RIP-relative operands made absolute), the loop is equal to the `asset_to_oi_cap` loop (`0x2202220`, `0x4151980`, `0x52c5a70`) except for its entry writer |
| recent entry | `0x22896e0` | `0x41c02e0` | `0x5316400` | When `[rcx + 0x1c] != 2` it stores `0x92`. It calls the key stage, then on the streaming path runs `mov rdx, qword ptr [rbp]` (value), `call` the signed writer, then the end stage |
| signed writer | `0x25e8e80` | `0x3d50f20` | `0x4e38270` | Thresholds: `cmp rdx, -0x21` (byte `dl`), `-0x81` → `0xd0`, `-0x8001` → `0xd1` and `rol dx, 8`, `0xffffffff7fffffff` → `0xd2` and `bswap edx`, `jge` at `-0x80000000`, else `0xd3` and `bswap rdx`. From 0 up: `0x80` (one byte), `0x100`, `0x10000`, `shr rax, 0x20` → helpers |
| width helpers | `0x25ea2a0`, `0x25ea640`, `0x25ea6e0`, `0x25eaab0` | `0x3d51be0`, `0x3d51c70`, `0x3d51ea0`, `0x3d52270` | `0x57d03d0`, `0x57d0470`, `0x57d06b0`, `0x57d0a80` | marker stores `0xcc`; `0xcd` and `rol si, 8`; `0xce` and `bswap esi`; `0xcf` and `bswap rsi` |
| guard | `0x2c7dea0` | `0x4229cc0` | `0x5616e10` | header `((byte [w + 0x1b] ^ 1) << 4) \| 0x82`. Then `0xab` plus the `last_bucket` imm64/imm32 halves, then `uint([r15 + 8])`. Then `0xad` plus the `bucket_millis` halves, then `uint([r15])`. Both keys are written only when `[r14 + 0x1b] == 1` |
| set writer | `0x2246990` | `0x4177e10` | `0x52b7b50` | `root = [rdx]`, `height = [rdx + 8]`, `len = root ? [rdx + 0x10] : 0`. If `len >> 32 == 0`, `call` the array header. Then a loop of `call` B-tree next, `mov rdx, qword ptr [rax]`, `call` uint. Then finish |
| B-tree next | `0x2386c70` | `0x37c4aa0` | `0x51343f0` | It reads the remaining count at `[rdi + 0x40]`, `len` as a u16 at `node + 0x62` and `parent_idx` at `node + 0x60`. The key pointer is `node + 8 + 8 * idx`, and edge `idx + 1` is at `node + 0x70 + 8 * idx` |

`verify.py` also checks the exact direct-call target sets of the field helpers, the
recent loop and entry, the guard and the set writer, for each copy. None of these
bodies calls a map-header writer (`0x25e7540`, `0x3d4f9a0`, `0x57cdfd0`).

Copy 3 differs in two places:

- It passes the `0xd3` payload to an append callee (`0x5b2c010`, with `edx = 8`).
- It writes the one-byte non-negative case by calling `0x57cde80` with marker tag 0
  (`xor esi, esi`).

`verify.py` does not pin `0x57cde80` itself. Its disassembly passes the tag and the
payload to the normaliser `0x57d0b20`, which the shared-role verifier pins. That
normaliser returns the payload unchanged for tag 0.

Reproduction excerpt (copy 1):

```
2bc27cc: e8af2763ff        call 0x21f4f80         ; asset_to_recent_oi, value+0x08
21f507f: e8dcc80500        call 0x2251960         ; same loop code as 0x2202220
2289808: e873f63500        call 0x25e8e80         ; signed value writer
2c7dee1: 498b5708          mov rdx, qword ptr [r15 + 8]   ; last_bucket
2c7dfa5: 498b17            mov rdx, qword ptr [r15]       ; bucket_millis
2246a24: e8e7113a00        call 0x25e7c10         ; set: array header
```

## Reproduce

From the repository root, with Python 3, Capstone 5.0.7 and Rust/Cargo 1.95.0
(offline):

```sh
sh research/work-items/RE-007-node115-main-oi-state-fields/replay.sh
(cd research/work-items/RE-007-node115-main-oi-state-fields && sha256sum -c MANIFEST.sha256)
```

`replay.sh` runs these steps in order:

1. It hashes the ELF and runs `verify.py`.
2. It checks that `verify.py` refuses an input with another digest.
3. It runs the shared-role verifier of RE-007-node115-hip3-oi-cap-pairs.
4. It extracts the base tree into `work/` and runs `cargo test` three times: on the
   base, on the base with the new tests (red), and on the red tree with the new
   `lib.rs` and `schema.rs`.
5. It compiles the six `DexMetadata::Main` literals from `src/exchange/tests` against
   the fixed types, both the current literals and the base ones.

[`validation.txt`](validation.txt) is the raw output:

- 42 bodies, 5,928 instructions and 358 facts, with 367 of 367 corruption controls
  caught.
- The shared-role verifier reports 348 of 348 controls caught.
- The base passes.
- The red tree does not compile: `RecentOiBucketGuard` does not exist and the fields
  are `Vec<u8>`.
- The fixed tree passes all 9 tests.
- The current exchange literals build. The base literals fail with 14 type mismatches.

The verifiers only read the ELF. Neither script runs or emulates the captured node.

Replay repair (2026-12-17). `replay.sh` copied `integration.rs`, `lib.rs` and
`schema.rs`, and read the exchange literals, from the working tree. After later
registry work the copied files no longer compile on base `7453b0b39`, so the red and
fixed runs and both literal probes failed to build. The landed commit `830f7c7ac` was
rebased over other registry changes, so its whole files do not build on the base
either. `replay.sh` now works as follows:

- red and fixed apply the packet commit's own diff of the three files
  (`git diff 830f7c7ac^ 830f7c7ac`) to the base tree. The patches apply with line
  offsets only.
- The probe side that read the working tree is now named `packet` and reads
  `830f7c7ac`.
- Two runs are new. `main_oi_state_fields_match_node115_helpers` runs on the current
  crate, and the current exchange literals are compiled against the current crate.
- The script exits 1 on any other outcome than the expected one.

[`replay-2026-12-17.txt`](replay-2026-12-17.txt) is its output at `ed99d26a7`:

- The base, red and fixed runs equal `validation.txt`, apart from timings and the
  digest-control line, which prints the hash of `replay.sh` itself.
- The packet literals build and the base literals fail with the same 14 type
  mismatches.
- The current test and the current literals pass.

`validation.txt` and `verify.py` are unchanged.

Corruption controls:

- Every fact has one byte of its instruction flipped (the last byte); the fact must
  then fail.
- The array-header call of each recent loop and set writer is redirected to the copy's
  map-header writer; the call-set check must then fail.
- One byte of each recent loop's ring stride is flipped; the loop equality must then
  fail.

## Implementation and comparison

- `msgpack::write_i64` (`src/dex-registry/src/lib.rs`) has the signed thresholds
  above.
- `schema.rs` adds the following:
  - `encode_uint_pairs` (the `asset_to_oi_cap` loop, now shared with that field);
  - `encode_uint_int_pairs`;
  - `RecentOiBucketGuard::encode_msgpack`;
  - the set writer in `DexMetadata::encode_msgpack`.
- Entries of the two pair fields keep the order the caller gives, which models both
  container forms.
- The test `main_oi_state_fields_match_node115_helpers` in
  `src/dex-registry/tests/integration.rs` checks the whole `{"Main": ...}` envelope in
  array and map modes:
  - every signed width boundary (`0`, `-1`, `-32`, `-33`, `-128`, `-129`, `-32768`,
    `-32769`, `i32::MIN`, `i32::MIN - 1`, `i64::MIN`, `127`, `128`, `i64::MAX`);
  - unsorted override entries;
  - a guard with a `0xcf` value and a `0xcd` value;
  - a set whose ascending order differs from its insertion order;
  - the all-empty value `94 90 90 92 00 00 90`.
- The expected bytes were derived by hand from the pinned facts, not from the encoder.
  No compiled-code comparison or byte window is claimed.
- The six `src/exchange/tests` literals now use `vec![]` and `Default::default()`.

## Results and limitations

- 42 bodies (5,928 instructions), 358 facts, 18 call-set checks, 3 loop equalities and
  367/367 corruption controls (`validation.txt`). The four `Main` helper contracts are
  closed for writers with `+0x1c != 2` and flag 0 or 1.
- Signedness and widths: `asset_to_recent_oi` values are read as qwords and sent to the
  signed writer, so Rust uses `i64`. Keys, overrides, guard fields and set keys are
  read as qwords and sent to the unsigned writer, so Rust uses `u64`. The field
  meanings (units of `bucket_millis`, what "recent OI" counts) are not established.
- The set layout is an inference. `len` at `node + 0x62` immediately after 11 key slots
  means the value type is zero-sized, which matches a B-tree set of 8-byte keys.
- Which container form live state holds is unresolved.
- Not modelled:
  - byte `+0x1c == 2` (buffered tuples, which flush through an array header and
    uint bytes);
  - struct-as-map flag 2 (the field helpers write keys for any nonzero flag, the
    inline keys only for flag 1);
  - sequences of 2^32 or more entries.
- `src/exchange` itself could not be built offline, because `serde` is missing for
  `action-dispatch`. Only its `Main` literals were compile-probed. No progress gate is
  requested.

Next question: which #115 code writes `asset_to_recent_oi` and
`reset_recent_oi_bucket_guard`? Find the instructions that store the value+0x08 entries
and the guard words, starting from callers of the B-tree insert for the value+0x08
container. Record the bucket arithmetic that compares `last_bucket` with
`bucket_millis`.
