# RE-007 #3920: How does node #115 write Hip3 `schema.asset_to_oi_cap`?

- Component ID: `dex-registry` (issue #3920).
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `fdc5f7f63d9a9556c106652c6bf5a99eb8df04b8`.
  No reference source was used.
- Claim status: observation for the instruction facts below. The msgpack reading
  (`0x90|n`, `0xdc`, `0xdd`, `0x92`, `0xcc`..`0xcf`) is an inference from those
  bytes. The Rust result is an independently written encoder.
- Scope included: the `asset_to_oi_cap` field of the Hip3 `schema` record, from the schema
  serializers down to the integer writer, in all three serializer copy families. This
  includes the fix to `src/dex-registry/src/schema.rs`.
- Scope excluded: the action that mutates the field (see the next question), the
  deserializer, writers whose byte `+0x1c` is 2, unwinding pads and any progress gate.

## Answer

#115 writes `asset_to_oi_cap` as a MessagePack **array of two-element arrays**:
`array_header(n)`, then `0x92 uint(key) uint(value)` for each entry. Before this change
the Rust encoder wrote a map (`0x80|n`, then bare key and value). For any non-empty
value that gave different bytes, and the header differed even for an empty map.
`Hip3Schema::encode_msgpack` now emits the #115 form.

Earlier packets interpreted these bodies:
[field helpers](../dex-registry-hip3-subrecord-helpers-115/README.md),
[container writers](../dex-registry-container-writers-115/README.md) and
[stage writers](../dex-registry-stage-writers-115/README.md). The stage-writer packet
records this wire form, but the Rust encoder did not follow it. This packet checks the
facts again with a static verifier and fixes the encoder. It does not re-count the
interpreted cases from those packets. The 30 bodies have 28 distinct hashes, because
the three normalisers are byte-identical. Each of the 28 equals a hash recorded in the
`functions.tsv` of an earlier `dex-registry-*` packet.

## Evidence

Coordinates are ELF virtual addresses (`.text` file offset = VA − `0x1000`). Extents
are `.eh_frame` FDE `[start, end)` values. `verify.py` checks that each body decodes
exactly to its FDE end and checks the body SHA-256.

| Step | Copy 1 | Copy 2 | Copy 3 | Pinned facts (all copies) |
| --- | --- | --- | --- | --- |
| schema record | `0x2bc17c0` | `0x449ef90` | `0x549c580` | `mov r14, rsi` (value), `mov r15, rdx` (writer), `lea rdx, [r14 + 0x30]`, `mov rsi, r15`, call to the field helper |
| field helper | `0x2ce96a0` | `0x44f7950` | `0x5676d60` | `cmp byte ptr [rsi + 0x1b], 0` gates `0xaf` plus two imm64 halves (`asset_to`, `o_oi_cap` at +7), giving the 15-byte key. It then calls the map loop with the writer and the iterator |
| map loop | `0x2202220` | `0x4151980` | `0x52c5a70` | if `n >> 32 == 0`: `call` **array header** with the writer, then the entry writer with `rsi` = key pointer, `rdx` = key pointer + 8 (16-byte slices), `rcx` = writer |
| array header | `0x25e7c10` | `0x3d50540` | `0x57cee80` | `n < 0x10` → `0x90`, normalized to `0x90 \| (n & 0xf)`; `n < 0x10000` → `0xdc` and `rol r12w, 8`; otherwise `0xdd` and `bswap r12d` |
| entry writer | `0x22877f0` | `0x41bf660` | `0x5315e20` | `cmp byte ptr [rcx + 0x1c], 2`. If not 2: store `0x92` and use a streaming state `2^63`. Then call the key, value and end stages |
| key, value stage | `0x2296160`, `0x2296fa0` | `0x41cfc10`, `0x41d06f0` | `0x53206b0`, `0x5320130` | streaming state (`neg` overflows) → `mov rdx, qword ptr [rdx]`, `call` uint writer |
| end stage | `0x22999e0` | `0x41d4150` | `0x5325140` | streaming state → result `2^63 + 4` (OK), no output |
| uint writer | `0x25e9f10` | `0x3d51450` | `0x57cfd20` | `< 0x100`: fixint if bit 7 is clear, else `0xcc`. `< 0x10000`: `0xcd` and `rol dx, 8`. High dword zero: `0xce` and `bswap edx`. Otherwise `0xcf` and `bswap rdx` |

The verifier checks 345 instruction facts (115 per copy) and the exact set of direct
call targets of each map loop. Those targets are the array header, the entry writer, the
B-tree `next`, finish and `_Unwind_Resume`. None of them is a map-header writer of the
Main/Hip3 serializers (`0x25e7540`, `0x3d4f9a0`, `0x57cdfd0`).

Reproduction excerpt (copy 1):

```
22022b4: 4c89fe          mov rsi, r15
22022b7: e854593e00      call 0x25e7c10        ; array header, not 0x25e7540
2287810: 80791c02        cmp byte ptr [rcx + 0x1c], 2
228782b: c6043092        mov byte ptr [rax + rsi], 0x92
229622f: 488b12          mov rdx, qword ptr [rdx]
2296238: e8d33c3500      call 0x25e9f10        ; uint writer
```

## Reproduce

From the repository root, with Python 3, Capstone 5.0.7 and Rust/Cargo 1.95.0 (offline):

```sh
sh research/work-items/RE-007-node115-hip3-oi-cap-pairs/replay.sh
(cd research/work-items/RE-007-node115-hip3-oi-cap-pairs && sha256sum -c MANIFEST.sha256)
```

`replay.sh` hashes the ELF and runs `verify.py`. It then checks that `verify.py`
refuses an input with another digest. Finally it extracts the base tree into `work/`
and runs `cargo test` three times:

- base;
- base with the new test (red);
- the red tree with the fixed `schema.rs`.

[`validation.txt`](validation.txt) is the raw output. It reports 348 of 348
corruption controls caught. The base passes and the red tree fails the new test: at the
oi-cap position it gets `128` (`0x80`) where `144` (`0x90`) is expected. The fixed tree
passes all 8 tests. The verifier only reads the ELF. Neither script runs or emulates the
captured node.

Corruption controls: for every fact, one byte of its instruction is flipped (the last
byte, which holds the immediate, displacement or `rel32`). The fact must then fail.
Also, each map loop's header call is redirected to that copy's map-header writer, and
the call-set check must then fail.

Replay repair (2026-12-17). `replay.sh` copied `integration.rs` and `schema.rs` from
the working tree into the base tree. After later registry work those files no longer
compile on base `fdc5f7f63`, so the red and fixed runs failed to build. The landed
commit `48a8f7ddd` was rebased over other registry changes, so its whole files do not
build on the base either. `replay.sh` now applies the packet commit's own diff of the
two files (`git diff 48a8f7ddd^ 48a8f7ddd`) to the base tree. Both patches apply with
line offsets only. It also runs `asset_to_oi_cap_is_an_array_of_uint_pairs` on the
current crate, and exits 1 unless base passes, red fails, and fixed and current pass.
[`replay-2026-12-17.txt`](replay-2026-12-17.txt) is its output at `ed99d26a7`:

- The base, red and fixed runs equal `validation.txt`, apart from timings, the thread
  id and the digest-control line, which prints the hash of `replay.sh` itself.
- The red tree fails the same assertion at `tests/integration.rs:383`.
- The current crate passes the test.

`validation.txt` and `verify.py` are unchanged.

## Implementation and comparison

`src/dex-registry/src/schema.rs` adds `encode_oi_cap_pairs`. It writes
`write_array_len(n)`, then for each entry, in ascending key order,
`write_array_len(2)`, `write_u64(key)` and `write_u64(value)`. The existing
shortest-form `write_u64` and `write_array_len` have the same thresholds as the pinned
uint and array-header facts.

The test `asset_to_oi_cap_is_an_array_of_uint_pairs` in
`src/dex-registry/tests/integration.rs` checks the whole array-mode schema record for
these cases:

- an empty map;
- a single entry;
- every uint width for keys and values;
- the 15/16-entry header boundary (`0x9f` and `0xdc 00 10`).

In map mode it also checks the bytes after the inline key. The expected bytes were
derived by hand from the pinned facts, not from the encoder. No compiled-code
comparison or byte window is claimed.

## Results and limitations

- 30 bodies (3,776 instructions), 345 facts, 3 call-set checks and 348/348 corruption
  controls (`validation.txt`). The Rust wire-form defect is fixed with a red/green test.
- Key width: the native key is a full qword. The B-tree keys have stride 8 per the
  container-writer packet, and the stage reads `qword ptr [rdx]`. The Rust map remains
  `BTreeMap<u32, u64>`, which `src/exchange` also uses, so keys ≥ 2^32 cannot be
  represented.
- Representation order: the field helper also accepts a ring-buffer representation,
  which the map loop writes in slice order. Rust always writes in sorted key order.
  Which representation live state holds is unresolved.
- Not modelled: writers with byte `+0x1c == 2`, which use a buffered pair header, and
  the buffered map-loop path for `n ≥ 2^32`.
- Still opaque in Rust: the Main fields and the Hip3 `hip3_backstop_liquidator_state`,
  `ss` and `df` blobs.
- The downstream `src/exchange` tests could not be built offline on the worker box,
  because `serde` is missing from the offline index of its `action-dispatch` dependency.
  No public API changed. No progress gate is requested.

Next question: trace `setOpenInterestCaps`, the raw `Hip3DeployAction` tag 7 named at
`0x28c2ddb`. In `0x2c47660`:

- Its first stage calls `0x2c66fe0`. That function rejects more than 10,000 entries
  (`0x158`), resolves every coin through `0x2c66560`, and requires all of them to share
  `row+0x50`; otherwise it returns `0xf8`.
- It then sets selector `0x0e` and jumps to the permission check at `0x2c4834f`.
- The action-specific arm is at `0x2c48fb3`.

Find the instruction that writes the schema `+0x30` container, and the key and value it
stores.
