# RE-004: node 115 spot quote lookup 0x420e860 (561 B) and book reset 0x420eaa0 (225 B), relocation-qualified matches

Issue: 3908 (assets / fixed-point quantities, RE-004). Target: Linux x86-64 node 115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

## Result (observed, see offline.log)

| FDE | size | raw-equal | relocation-qualified |
|-----|------|-----------|----------------------|
| 0x420e860..0x420ea91 | 561 B | 534 B | yes (0 non-relocation difference bytes, 140 = 140 instructions) |
| 0x420eaa0..0x420eb81 | 225 B | 213 B | yes (0 non-relocation difference bytes; added 2026-12-22) |

One **new window** `node115-re004-spotql-assets-420e860`; census.py refuses extents that overlap the registry or
shards, and overlaps.py printed nothing after registration. This is a relocation-qualified match, not a
byte-for-byte one: the 27 differing bytes all lie inside the 7 relocation fields (28 B: the direct call to the
binary_search_by monomorph 0x4551e90, three Location loads, the GOT unwrap_failed call and two GOT
panic_bounds_check calls).

Second window `node115-re004-spotql-assets-420eaa0` (added 2026-12-22): `reset(book: &mut Book)`, i.e.
`*book = Book::Small(VecDeque::new())` for the same hybrid book. Observed: the cap niche (i64::MIN) selects the
B-tree, which is drained in place through `dying_next` (0x3906cb0) with no per-value drop; otherwise the deque
buffer (cap * 0x50 bytes) is freed through `sdallocx`; then cap 0, dangling pointer 8, head 0 and len 0 are
stored. It has three callers through GOT slot 0x64e6b30 (0x28d00b7, 0x538f64e, 0x539a46e, large dex-registry lead
functions); it is kept under assets with the lookup because it is code of the same Book type. Inferred: the
`BTreeMap` drop is inlined only when a second never-inlined consumer of `BTreeMap<u64, Val>` exists
(`drain_large` in sl.rs, a stand-in); without it the reset is 102 B (negative control 2 in offline.log).

Twin scan (checks.py twins): of the 42 561-byte .text FDEs only 0x420e860, and of the 112 225-byte FDEs only
0x420eaa0, is relocation-qualified against its committed body.

The callee 0x4551e90 is already registered (`node115-foundation-map-search-4551e90`, rust-alloc dependency) and is
not credited here; nothing beyond this one FDE is credited.

## Shape (observed from the target disassembly)

`fn(out: *mut Option<Out>, book: &Book, meta: &Meta, quote: u64)`:

1. `meta.kind` (u32 at +0) != 1 -> None;
2. `tok = meta.tokens.get(meta.token).unwrap()` (tokens ptr +0x30 / len +0x38, stride 0x158; token +0x8;
   Location l1/src/spot_meta.rs:119:33);
3. two linear scans over `tok.spots` (Vec<u64>, ptr +0x58 / len +0x60): the first spot whose
   `meta.universe[i]` (ptr +0x18 / len +0x20, stride 32, bounds check at l1/src/spot_meta.rs:590:25) has word +8 == 0
   (kept on the stack as the lookup key), then the first whose word +8 == `quote`; either miss -> None;
4. hybrid book lookup by that key: cap niche i64::MIN marks Large (BTreeMap<u64, Val 72 B>: keys +0x8, vals +0x60,
   len +0x37a, edges +0x380, search inlined); Small is VecDeque<(u64, Val)> (stride 0x50) searched by the
   out-of-line binary_search_by 0x4551e90 and then indexed (wrapped head);
5. hit -> Some { spot: second scan result, x: Val+0x38 / 100, f1: Val+0x10 (f64), f2: Val+0x40 (f64) }; the tag
   (0 or 1) is a single phi store after the lookup.

## Inferences (not proven by bytes alone)

* Source shape: `book.get(&a).map(|v| { let x = v.x; Out { spot: b, f2: v.f2, x: x / 100, f1: v.f1 } })` after two
  `find(..)?` scans. The `.map` closure (not `let v = book.get(&a)?; Some(..)`) gives the phi-stored tag; reading
  `v.x` before `v.f2` and `v.f2` before the division gives the target's load order. The literal-order negative
  control `Out { spot: b, x: v.x / 100, f1: v.f1, f2: v.f2 }` is 561 B but not relocation-qualified (offline.log).
* Word +8 of a universe entry reads as the pair's quote token (0 = the base quote token), so `a` is the token's
  spot pair against token 0 and `b` the pair against `quote`; Val, x / 100 and the two f64 fields are **unknown**
  in meaning. All names are inferred.

## Reproduce

    python3 RE/census.py --verify
    python3 RE/census.py --verify --rebuild
    python3 RE/compare.py DEPS_DIR
    python3 RE/checks.py twins
    python3 RE/checks.py neg DEPS_DIR

(RE = research/work-items/RE-004-node115-spot-quote-lookup.) Toolchain: rustc 1.95.0, opt-level=3,
overflow-checks, lto=thin, codegen-units=256 for hl_sl_l1; only external crate tikv-jemallocator =0.6.0 (global
allocator). Harness l1 source is forbid(unsafe_code) clean-room Rust under MIT.

## Operand content (2026-12-22)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. Before this change the harness named invented panic files (sl.rs). It now reports the locations node 115 has: l1/src/spot_meta.rs:119:33 (token lookup unwrap) and :590:25 (spot index). They sit in harness files named after the node files, whose other lines are not recovered; lines and columns are set by padding. The bodies are unchanged (census rebuild: Verified 1 complete first-party assets FDE(s) (561 B, raw_equal=534 B / 95.19%)). offline.log holds the build, the audit and the census rebuild.
