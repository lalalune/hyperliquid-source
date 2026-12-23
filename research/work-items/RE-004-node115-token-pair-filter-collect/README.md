# RE-004: node 115 token-pair filter collect 0x5b85800 (501 B, relocation-qualified match)

Issue: 3908 (assets / fixed-point quantities, RE-004). Target: Linux x86-64 node 115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

## Result (observed, see offline.log)

| FDE | size | raw-equal | relocation-qualified |
|-----|------|-----------|----------------------|
| 0x5b85800..0x5b859f5 | 501 B | 473 B | yes (0 non-relocation difference bytes) |

One **new window** `node115-re004-tokpair-assets-5b85800`; census.py refuses extents that overlap the registry or
shards, and overlaps.py printed nothing after registration. This is a relocation-qualified match, not a
byte-for-byte one: the 28 differing bytes all lie inside relocation fields (call/GOT/Location displacements).

## Shape (observed from the target disassembly)

`Vec<(usize, &Item)>::from_iter` over a by-reference iterator `rsi = {cur, end, &Toks, &u64}`:

1. walk 0x120-byte items; the cursor is written back to `rsi[0]` on every step of the first scan;
2. the u64 at item +0x110 indexes a Vec of 32-byte records (ptr +8, len +0x10 of the Toks struct), bounds-checked with
   panic_bounds_check (GOT 0x64df620, Location l1/src/spot_meta.rs:590:25); record words +0 and +8 are each compared
   with the query (`==` either keeps the item);
3. no hit gives an empty Vec (cap 0, dangling 8, len 0); the first hit allocates 0x40 bytes (GOT 0x64df480, failure to
   GOT 0x64df498), stores (index, &item), cap 4, len 1; later hits push through the local RawVec reserve 0x5963a10
   (len, 1, align 8, elem 16);
4. the unwind pad frees cap*16 bytes with the sized deallocation GOT 0x64df4a0 and resumes (0x63f0a50).

The compiled relocations name the same callees: _rjem_malloc, RawVecInner::reserve::do_reserve_and_handle,
panic_bounds_check (twice), raw_vec::handle_error, _rjem_sdallocx, _Unwind_Resume, plus the harness Location
(the target Location string is l1/src/spot_meta.rs; the harness file name differs, masked as a relocation field).

## Inferences (not proven by bytes alone)

* Source shape: `items.iter().filter(|it| [t.tok(it.tok).id, t.tok(it.tok).key].contains(q)).map(|it| (it.tok, it)).collect()`.
  The array `.contains(q)` is what keeps the per-step cursor store and the in-loop reloads of the record Vec:
  the `||` spellings (filter_map, filter+map, map+filter, direct indexing) give 506 or 540 bytes
  (negative control in offline.log: 506 B). The exact spelling is still **not** determined.
* The Location is shared with 0x5b7c5a0 (RE-004-node115-token-index-collect, `.toks[i]`), so the same Toks model is
  reused; what the two compared record words mean, and what the 0x120-byte items are, is **unknown**.
* 0x234c8e0 (506 B, same Location) is a near-twin (its reserve callee is the other local copy 0x231e050); it is **not**
  matched or registered here.

## Reproduce

    python3 RE/census.py --verify
    python3 RE/census.py --verify --rebuild
    python3 RE/compare.py DEPS_DIR

(RE = research/work-items/RE-004-node115-token-pair-filter-collect.) Toolchain: rustc 1.95.0, opt-level=3,
overflow-checks, lto=thin, codegen-units=256 for hl_tf_l1; only external crate tikv-jemallocator =0.6.0 (global
allocator). Harness l1 source is forbid(unsafe_code) clean-room Rust under MIT.

## Operand content (2026-12-22)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. Before this change the harness named invented panic files (tf.rs). It now reports the locations node 115 has: l1/src/spot_meta.rs:590:25 (token index; found by tools/panic_locations_115.py, which reads every Location #115 loads). They sit in harness files named after the node files, whose other lines are not recovered; lines and columns are set by padding. The bodies are unchanged (census rebuild: Verified 1 complete first-party assets FDE(s) (501 B, raw_equal=473 B / 94.41%)). offline.log holds the build, the audit and the census rebuild.
