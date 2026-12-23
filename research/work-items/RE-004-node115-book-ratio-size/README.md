# RE-004: node 115 book ratio scaled size 0x38b7060 (695 B, relocation-qualified match)

Issue: 3908 (assets / fixed-point quantities, RE-004). Target: Linux x86-64 node 115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

## Result (observed, see offline.log)

| FDE | size | raw-equal | relocation-qualified |
|-----|------|-----------|----------------------|
| 0x38b7060..0x38b7317 | 695 B | 632 B | yes (0 non-relocation difference bytes, 169 = 169 instructions) |

One **new window** `node115-re004-bkratio-assets-38b7060`; census.py refuses extents that overlap the registry or
shards, and overlaps.py printed nothing after registration. This is a relocation-qualified match, not a
byte-for-byte one: the 63 differing bytes all lie inside the 16 relocation fields (64 B: the direct call to the
binary_search_by monomorph 0x455cc40, the GOT call to libm round 0x63efe40, twelve RIP-relative .rodata loads
(u64-to-f64 conversion masks, clamp bounds, 1e-15, abs mask, 2^63, 2^64), the Location load and the GOT
unwrap_failed call).

Twin scan (checks.py twins): of the 29 695-byte .text FDEs only 0x38b7060 is relocation-qualified against bodies.bin.
checks.py rodata reads the f64 constants -1.0, 1.0, 1e-15, 2^63 and 2^64 at their .rodata addresses.

Both callees are already registered and are not credited here (`node115-foundation-map-search-455cc40`,
rust-alloc dependency; `node115-std-63efe40`, compiler-builtins dependency); nothing beyond this one FDE is
credited.

## Shape (observed from the target disassembly)

`fn(book: &Book, asset: u64, n: u64, meta: &Meta) -> u64`:

1. hybrid book lookup by `asset`: cap niche i64::MIN marks Large (BTreeMap<u64, Val 48 B>: keys +0x218, vals at
   +0 stride 0x30, len +0x272, edges +0x278, search inlined; the search at 0x38b70c8 reads
   `[node + i*8 + 0x220]` with i starting at -1); Small is VecDeque<(u64, Val)> (stride 0x38) searched
   by the out-of-line binary_search_by 0x455cc40;
2. on a hit: the u64 at Val+0x18 is converted to f64 first and compared with the f64 at Val+0x10 (greater -> 0.0);
   the f64s at Val+0 (a) and Val+8 (b) must be finite (integer abs-mask tests against 0x7fefffffffffffff) and
   |b| >= 1e-15; r = a / b if finite, else 0.0; a miss also gives 0.0;
3. `asset / 10000 == meta.dex` (+0x50) and `asset % 10000 < meta.universe.len` (+0x10), else unwrap_failed with
   Location l1/src/perp_meta.rs:163:38 (the element itself is never read);
4. x = (1.0 + clamp(r, -1.0, 1.0)) * (n as f64), rounded by GOT 0x63efe40, max(x, 0.0); non-finite -> 0.0,
   above 2^64 -> 2^64; saturating f64 -> u64 conversion; result `.max(1)`.

## Inferences (not proven by bytes alone)

* Source shape: `book.get(&asset).and_then(ratio).unwrap_or(0.0)` with `ratio(v) -> Option<f64>`: `if (v.d as f64) < v.c
  { return None }`, then `fin(v.a)?`, `fin(v.b)?`, `b.abs() < 1e-15 -> None`, `fin(a / b)`, where `fin` is
  `if x.is_finite() { Some(x) } else { None }`. Writing the comparison as `(v.d as f64) < v.c` is what puts the conversion
  of d before the load of c; the `v.c > v.d as f64` negative control is 695 B but not relocation-qualified (offline.log).
  An f64 (rather than Option) ratio helper, or `abs() <= f64::MAX` finiteness tests, gave other sizes in
  unlogged exploration; no numbers are claimed for them here.
* `meta.asset(asset).unwrap()` is evaluated only for its panic (the result is unused), and the final value is a
  size-like count clamped to at least 1. What Val's fields mean and what n counts are **unknown**; all names are
  inferred.

## Reproduce

    python3 RE/census.py --verify
    python3 RE/census.py --verify --rebuild
    python3 RE/compare.py DEPS_DIR
    python3 RE/checks.py twins
    python3 RE/checks.py rodata

(RE = research/work-items/RE-004-node115-book-ratio-size.) Toolchain: rustc 1.95.0, opt-level=3,
overflow-checks, lto=thin, codegen-units=256 for hl_br_l1; only external crate tikv-jemallocator =0.6.0 (global
allocator). Harness l1 source is forbid(unsafe_code) clean-room Rust under MIT.

## Operand content (2026-12-22)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. Before this change the harness named invented panic files (br.rs). It now reports the locations node 115 has: l1/src/perp_meta.rs:163:38 (asset lookup unwrap). They sit in harness files named after the node files, whose other lines are not recovered; lines and columns are set by padding. The bodies are unchanged (census rebuild: Verified 1 complete first-party assets FDE(s) (695 B, raw_equal=632 B / 90.94%)). offline.log holds the build, the audit and the census rebuild.
