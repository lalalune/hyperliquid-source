# RE-004: node 115 token-index collect 0x5b7c5a0 (398 B, relocation-qualified match)

Issue: 3908 (assets / fixed-point quantities, RE-004). Target: Linux x86-64 node 115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

## Result (observed, see offline.log)

| FDE | size | raw-equal | relocation-qualified |
|-----|------|-----------|----------------------|
| 0x5b7c5a0..0x5b7c72e | 398 B | 370 B | yes |

One **new window** `node115-re004-tokidx-assets-5b7c5a0`; the extent was not in the registry or shards before
(census.py refuses overlaps) and `overlaps.py` printed nothing after registration. A relocation-masked scan of all
79 FDEs of 398 bytes found no second copy.

## Shape (observed from the target disassembly)

`Vec<usize>::from_iter` over a by-reference iterator `rsi` of four words:
`[0]` = pointer to a `Vec` of 32-byte records (ptr at +8, len at +0x10), `[1]` = pointer to a u64 key,
`[2..4]` = a `Range<usize>` (start, end).

1. scan forward from start; each index is bounds-checked against the Vec length (panic_bounds_check GOT 0x64df620,
   Location l1/src/spot_meta.rs:590:25) and the record word at offset 8 is compared with the key;
2. no hit before end gives an empty Vec (cap 0, dangling ptr 8, len 0);
3. the first hit allocates 0x20 bytes (__rust_alloc GOT 0x64df480; failure goes to handle_alloc_error GOT 0x64df498),
   stores the index and sets capacity 4, length 1; later hits push, growing through the local RawVec reserve
   0x5963a10 (len, 1, align 8, elem 8);
4. the unwind pad frees the buffer with the sized deallocation GOT 0x64df4a0 (ptr, cap*8, 0) and resumes.

## Inferences (not proven by bytes alone)

* The source shape `(a..b).filter(|&i| toks[i].key == *key).collect::<Vec<usize>>()` reproduces the bytes; four other
  spellings (filter_map with if/then_some, a move closure, an explicit push loop) gave the same 398-byte body in the
  scratch harness, so the exact spelling is **not** determined.
* The bounds-check Location is shared with 0x3c118e0 (`.toks[i]` of the spot-meta token table), which is why the
  records are called tokens here; which field sits at offset 8 and what the key means are **unknown**. The harness
  uses `#[repr(C)]` only to pin that field to offset 8 (negative control 2: without it the offset changes and the
  match fails).
* The unwind pad needs the tikv-jemallocator global allocator (negative control 1: the system allocator gives a
  390-byte body), consistent with the earlier RE-004 wire-qty packet.
* 0x235feb0 (403 B, same Location) is a near-twin whose only differences are where the length store sits in the push
  loop; it is **not** matched or registered here. Moving the model to a second crate or changing the spelling did not
  produce it.

## Reproduce

    python3 research/work-items/RE-004-node115-token-index-collect/census.py --verify
    python3 research/work-items/RE-004-node115-token-index-collect/census.py --verify --rebuild
    python3 research/work-items/RE-004-node115-token-index-collect/compare.py DEPS_DIR

Toolchain: rustc 1.95.0, opt-level=3, overflow-checks, lto=thin, codegen-units=256 for hl_ti_l1; only external crate
tikv-jemallocator =0.6.0 (global allocator). Harness l1 source is `forbid(unsafe_code)` clean-room Rust under MIT.

## Commit title correction (audit 2026-12-17)

The landing commit 9e8c24c156 says "byte-for-byte". The evidence is a relocation-qualified match:
370/398 bytes raw-equal, the 28 differing bytes all inside the 36 relocation-field bytes.

## Operand content (2026-12-22)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. Before this change the harness named invented panic files (ti.rs). It now reports the locations node 115 has: l1/src/spot_meta.rs:590:25 (token index; found by tools/panic_locations_115.py, which reads every Location #115 loads). They sit in harness files named after the node files, whose other lines are not recovered; lines and columns are set by padding. The bodies are unchanged (census rebuild: Verified 1 complete first-party assets FDE(s) (398 B, raw_equal=370 B / 92.96%)). offline.log holds the build, the audit and the census rebuild.
