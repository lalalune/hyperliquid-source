# RE-004: node 115 hybrid-book amount extend fold 0x37bfc90 (518 B, relocation-qualified match)

Issue: 3908 (assets / fixed-point quantities, RE-004). Target: Linux x86-64 node 115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

## Result (observed, see offline.log)

| FDE | size | raw-equal | relocation-qualified |
|-----|------|-----------|----------------------|
| 0x37bfc90..0x37bfe96 | 518 B | 491 B | yes (0 non-relocation difference bytes, 123 = 123 instructions) |

One **new window** `node115-re004-bookamt-assets-37bfc90`; census.py refuses extents that overlap the registry or
shards, and tools/byte_window_overlaps.py printed nothing after registration. This is a relocation-qualified match,
not a byte-for-byte one: the 27 differing bytes all lie inside the 7 relocation fields (28 B: the out-of-line
binary_search_by call, two overflow Location loads, two GOT panic calls, two _Unwind_Resume calls).

Twin scan (checks.py twins): of the 60 518-byte .text FDEs only 0x37bfc90 is relocation-qualified against bodies.bin.

The callee 0x45547e0 (VecDeque::binary_search_by, 289 B) is **already registered** as
node115-foundation-map-search-45547e0 (dependency rust-alloc); it is not credited here.

## Shape (observed from the target disassembly)

`<Map<Map<Range<u64>, F1>, F2> as Iterator>::fold` driving `Vec<u64>::extend`:

1. the Map state is `{&meta, start, end, &st}` (rdi+0, +8, +0x10, +0x18), the fold accumulator is the
   SetLenOnDrop `{&mut len, local_len, buf}` (rsi); the final length is stored on exit and on both unwind pads;
2. per index i: `meta.dex (+0x50) * 10000` (jo -> panic_const_mul_overflow) `+ i` (jb -> panic_const_add_overflow),
   both with the Location l1/src/asset/pdi.rs:32:14 (0x646e3f8);
3. the book at st+0xf0 is an enum whose niche is the VecDeque capacity (isize::MIN, tested with neg/jno):
   * Small: `VecDeque<(u64, u64)>` (cap +0xf0, buf +0xf8, head +0x100, len +0x108) searched by an out-of-line
     binary_search_by(rdi = deque, rsi = &key); Ok(i) with i < len reads the wrapped 16-byte slot word +8;
   * Large: `BTreeMap<u64, u64>` (root +0xf8, height +0x100), search_tree **inlined** (keys at node+8, values at
     node+0x60, len u16 at node+0xba, edges at node+0xc0);
4. a miss in either variant pushes 0.

## Inferences (not proven by bytes alone)

* Source shape: `(start..end).map(|i| meta.dex * 10000 + i).map(|a| book.get(&a).copied().unwrap_or(0)).collect()`
  with `Book::get` using `binary_search_by(|(x, _)| x.cmp(k))`. Two separate maps are what put `&meta` before and
  `&st` after the Range in the Map state; a closure capturing only `&key` is what makes the bsearch take (deque, &key).
  The negative control (one fused closure + binary_search_by_key) is also 518 B but not relocation-qualified
  (356 raw-equal, 134 non-relocation difference bytes; offline.log).
* The key `dex * 10000 + i` is the per-dex asset id formula (Location l1/src/asset/pdi.rs:32:14, also used by
  0x22b3160 / 0x234b760); what the u64 book values mean (sizes, amounts) is **unknown**, as are the owner types of
  `meta` and `st`; the harness pads them with repr(C) arrays to place `dex` at +0x50 and the book at +0xf0.
* 0x37bf640 (RE-004-node115-token-amount-fold, partial) sits directly before this FDE and uses the same `dex` field;
  both are probably called from one caller, which is not identified here.

## Reproduce

    python3 RE/census.py --verify
    python3 RE/census.py --verify --rebuild
    python3 RE/compare.py DEPS_DIR
    python3 RE/checks.py twins

(RE = research/work-items/RE-004-node115-book-amount-extend.) Toolchain: rustc 1.95.0, opt-level=3,
overflow-checks, lto=thin, codegen-units=256 for hl_bv_l1; only external crate tikv-jemallocator =0.6.0 (global
allocator). Harness l1 source is forbid(unsafe_code) clean-room Rust under MIT.

## Operand content (2026-12-22)

The windows are byte-equal outside relocation fields. The operand-content audit (tools/operand_audit_115.py) compares the constants, strings, statics and panic locations behind each relocation with what node 115 loads. Before this change the harness named invented panic files (bv.rs). It now reports the locations node 115 has: l1/src/asset/pdi.rs:32:14 (asset id encoding). They sit in harness files named after the node files, whose other lines are not recovered; lines and columns are set by padding. The bodies are unchanged (census rebuild: Verified 1 complete first-party assets FDE(s) (518 B, raw_equal=491 B / 94.79%)). offline.log holds the build, the audit and the census rebuild.
